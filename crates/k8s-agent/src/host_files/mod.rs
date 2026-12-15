//! Stage 5 M1 Zero-SSH Host File Manager facade (`HostFileService`), jail, atomic ops, and staged uploads.

pub mod disk_usage;
pub mod jail;
pub mod ops;
pub mod staging;

use std::sync::Arc;

use common::{
    AbortHostFileWriteRequest, AgentResponse, AppendHostFileChunkRequest,
    BeginHostFileWriteRequest, ChmodHostPathRequest, CommitHostFileWriteRequest,
    CompressHostPathsRequest, CopyHostPathRequest, CreateHostDirRequest, DeleteHostPathRequest,
    DiskUsageRequest, ExtractHostArchiveRequest, ListHostDirRequest, MoveHostPathRequest,
    ReadHostFileChunkRequest, SearchHostFilesRequest, WriteHostFileRequest,
};
use tokio::sync::Semaphore;

use crate::config::AgentConfig;

pub use jail::{HostFileError, HostFileJail};
use staging::StagedUploadManager;

/// Cohesive dispatcher service owning root confinement jail, bounded `du` semaphore, and staged uploads.
#[derive(Clone)]
pub struct HostFileService {
    jail: HostFileJail,
    staging: Arc<StagedUploadManager>,
    du_sem: Arc<Semaphore>,
}

impl HostFileService {
    pub fn from_agent_config(config: &AgentConfig) -> Self {
        Self {
            jail: HostFileJail::from_agent_config(config),
            staging: Arc::new(StagedUploadManager::new()),
            du_sem: Arc::new(Semaphore::new(2)),
        }
    }

    /// Returns a cheap per-RPC clone sharing staged uploads & semaphores, applying the `HostFilesMutate` lease jail when active.
    pub fn scoped_for_lease(&self, lease_granted: bool) -> Self {
        if !lease_granted {
            return self.clone();
        }
        Self {
            jail: self.jail.with_leased_host_files_mutate(),
            staging: Arc::clone(&self.staging),
            du_sem: Arc::clone(&self.du_sem),
        }
    }

    pub fn jail(&self) -> &HostFileJail {
        &self.jail
    }

    pub fn abort_all_staged(&self) {
        self.staging.abort_all();
    }

    pub async fn list_dir(&self, req: ListHostDirRequest) -> AgentResponse {
        match ops::list_dir(self.jail.clone(), req).await {
            Ok(listing) => AgentResponse::HostDirListing(listing),
            Err(err) => err_to_response(err),
        }
    }

    pub async fn read_chunk(&self, req: ReadHostFileChunkRequest) -> AgentResponse {
        match ops::read_chunk(self.jail.clone(), req).await {
            Ok(chunk) => AgentResponse::HostFileChunk(chunk),
            Err(err) => err_to_response(err),
        }
    }

    pub async fn write_file(&self, req: WriteHostFileRequest) -> AgentResponse {
        match ops::write_file_atomic(self.jail.clone(), req).await {
            Ok(res) => AgentResponse::HostFileWritten(res),
            Err(err) => err_to_response(err),
        }
    }

    pub async fn begin_write(&self, req: BeginHostFileWriteRequest) -> AgentResponse {
        match self.staging.begin(self.jail.clone(), req).await {
            Ok(staged) => AgentResponse::HostFileWriteStaged(staged),
            Err(err) => err_to_response(err),
        }
    }

    pub async fn append_chunk(&self, req: AppendHostFileChunkRequest) -> AgentResponse {
        match self.staging.append(req).await {
            Ok(staged) => AgentResponse::HostFileWriteStaged(staged),
            Err(err) => err_to_response(err),
        }
    }

    pub async fn commit_write(&self, req: CommitHostFileWriteRequest) -> AgentResponse {
        match self.staging.commit(self.jail.clone(), req).await {
            Ok(res) => AgentResponse::HostFileWritten(res),
            Err(err) => err_to_response(err),
        }
    }

    pub fn abort_write(&self, req: AbortHostFileWriteRequest) -> AgentResponse {
        let existed = self.staging.abort(req);
        AgentResponse::CommandOk {
            message: Some(if existed {
                "staged file upload aborted".to_owned()
            } else {
                "staged upload session already closed".to_owned()
            }),
            detail: Some(serde_json::json!({
                "upload_id": req.upload_id,
                "existed": existed,
            })),
        }
    }

    pub async fn create_dir(&self, req: CreateHostDirRequest) -> AgentResponse {
        match ops::create_dir(self.jail.clone(), req).await {
            Ok(path) => AgentResponse::CommandOk {
                message: Some("directory created".to_owned()),
                detail: Some(serde_json::json!({ "path": path })),
            },
            Err(err) => err_to_response(err),
        }
    }

    pub async fn delete_path(&self, req: DeleteHostPathRequest) -> AgentResponse {
        match ops::delete_path(self.jail.clone(), req).await {
            Ok(path) => AgentResponse::CommandOk {
                message: Some("path deleted".to_owned()),
                detail: Some(serde_json::json!({ "path": path })),
            },
            Err(err) => err_to_response(err),
        }
    }

    pub async fn move_path(&self, req: MoveHostPathRequest) -> AgentResponse {
        match crate::host_files_ext::move_path(self.jail.clone(), req).await {
            Ok(res) => AgentResponse::HostPathMoved(res),
            Err(err) => err_to_response(err),
        }
    }

    pub async fn copy_path(&self, req: CopyHostPathRequest) -> AgentResponse {
        match crate::host_files_ext::copy_path(self.jail.clone(), req).await {
            Ok(res) => AgentResponse::HostPathCopied(res),
            Err(err) => err_to_response(err),
        }
    }

    pub async fn chmod_path(&self, req: ChmodHostPathRequest) -> AgentResponse {
        match crate::host_files_ext::chmod_path(self.jail.clone(), req).await {
            Ok(res) => AgentResponse::HostPathChmodded(res),
            Err(err) => err_to_response(err),
        }
    }

    pub async fn search_files(&self, req: SearchHostFilesRequest) -> AgentResponse {
        match crate::host_files_ext::search_files(self.jail.clone(), req).await {
            Ok(res) => AgentResponse::HostFilesSearched(res),
            Err(err) => err_to_response(err),
        }
    }

    pub async fn compress_paths(&self, req: CompressHostPathsRequest) -> AgentResponse {
        match crate::host_archive::compress_paths(self.jail.clone(), req).await {
            Ok(res) => AgentResponse::HostArchiveCreated(res),
            Err(err) => err_to_response(err),
        }
    }

    pub async fn extract_archive(&self, req: ExtractHostArchiveRequest) -> AgentResponse {
        match crate::host_archive::extract_archive(self.jail.clone(), req).await {
            Ok(res) => AgentResponse::HostArchiveExtracted(res),
            Err(err) => err_to_response(err),
        }
    }

    pub async fn analyze_disk_usage(&self, req: DiskUsageRequest) -> AgentResponse {
        match disk_usage::analyze_disk_usage(self.jail.clone(), &self.du_sem, req).await {
            Ok(res) => AgentResponse::DiskUsageReport(res),
            Err(err) => err_to_response(err),
        }
    }
}

fn err_to_response(err: HostFileError) -> AgentResponse {
    AgentResponse::Error {
        code: err.error_code(),
        message: err.to_string(),
    }
}
