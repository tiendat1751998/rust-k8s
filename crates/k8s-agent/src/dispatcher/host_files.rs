//! Host file browser, staged chunk transfers, archive compress/extract, and search RPC dispatch.

use common::{AgentCommand, NodeLeaseCapability};

use crate::rpc_auth::RpcExecutionContext;

use super::{AgentDispatcher, DispatchOutcome};

impl AgentDispatcher {
    pub(super) async fn try_dispatch_host_files(
        &self,
        cmd: AgentCommand,
        exec_ctx: &RpcExecutionContext,
    ) -> DispatchOutcome {
        let host_files = self
            .host_files
            .scoped_for_lease(exec_ctx.has_capability(NodeLeaseCapability::HostFilesMutate));
        let resp = match cmd {
            AgentCommand::ListHostDir(req) => host_files.list_dir(req).await,
            AgentCommand::ReadHostFileChunk(req) => host_files.read_chunk(req).await,
            AgentCommand::WriteHostFile(req) => host_files.write_file(req).await,
            AgentCommand::BeginHostFileWrite(req) => host_files.begin_write(req).await,
            AgentCommand::AppendHostFileChunk(req) => host_files.append_chunk(req).await,
            AgentCommand::CommitHostFileWrite(req) => host_files.commit_write(req).await,
            AgentCommand::AbortHostFileWrite(req) => host_files.abort_write(req),
            AgentCommand::CreateHostDir(req) => host_files.create_dir(req).await,
            AgentCommand::DeleteHostPath(req) => host_files.delete_path(req).await,
            AgentCommand::MoveHostPath(req) => host_files.move_path(req).await,
            AgentCommand::CopyHostPath(req) => host_files.copy_path(req).await,
            AgentCommand::ChmodHostPath(req) => host_files.chmod_path(req).await,
            AgentCommand::SearchHostFiles(req) => host_files.search_files(req).await,
            AgentCommand::CompressHostPaths(req) => host_files.compress_paths(req).await,
            AgentCommand::ExtractHostArchive(req) => host_files.extract_archive(req).await,
            AgentCommand::AnalyzeDiskUsage(req) => host_files.analyze_disk_usage(req).await,
            other => return DispatchOutcome::unhandled(other),
        };
        DispatchOutcome::handled(resp)
    }
}
