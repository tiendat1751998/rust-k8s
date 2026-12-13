//! Host file browser, staged chunk transfers, archive compress/extract, and search RPC dispatch.

use common::AgentCommand;

use super::{AgentDispatcher, DispatchOutcome};

impl AgentDispatcher {
    pub(super) async fn try_dispatch_host_files(&self, cmd: AgentCommand) -> DispatchOutcome {
        let resp = match cmd {
            AgentCommand::ListHostDir(req) => self.host_files.list_dir(req).await,
            AgentCommand::ReadHostFileChunk(req) => self.host_files.read_chunk(req).await,
            AgentCommand::WriteHostFile(req) => self.host_files.write_file(req).await,
            AgentCommand::BeginHostFileWrite(req) => self.host_files.begin_write(req).await,
            AgentCommand::AppendHostFileChunk(req) => self.host_files.append_chunk(req).await,
            AgentCommand::CommitHostFileWrite(req) => self.host_files.commit_write(req).await,
            AgentCommand::AbortHostFileWrite(req) => self.host_files.abort_write(req),
            AgentCommand::CreateHostDir(req) => self.host_files.create_dir(req).await,
            AgentCommand::DeleteHostPath(req) => self.host_files.delete_path(req).await,
            AgentCommand::MoveHostPath(req) => self.host_files.move_path(req).await,
            AgentCommand::CopyHostPath(req) => self.host_files.copy_path(req).await,
            AgentCommand::ChmodHostPath(req) => self.host_files.chmod_path(req).await,
            AgentCommand::SearchHostFiles(req) => self.host_files.search_files(req).await,
            AgentCommand::CompressHostPaths(req) => self.host_files.compress_paths(req).await,
            AgentCommand::ExtractHostArchive(req) => self.host_files.extract_archive(req).await,
            AgentCommand::AnalyzeDiskUsage(req) => self.host_files.analyze_disk_usage(req).await,
            other => return DispatchOutcome::unhandled(other),
        };
        DispatchOutcome::handled(resp)
    }
}
