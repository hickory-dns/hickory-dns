use std::{io, net::SocketAddr, time::Duration};

use tracing::{debug, warn};

use super::{ServerContext, optional_timeout, request_handler::RequestHandler};
use crate::net::{runtime::DnsTcpStream, xfer::Protocol};

pub(super) async fn handle_stream<S: DnsTcpStream>(
    stream: S,
    src_addr: SocketAddr,
    protocol: Protocol,
    stream_timeout: Option<Duration>,
    cx: &ServerContext<impl RequestHandler>,
) -> io::Result<()> {
    let (mut reader, mut writer) = stream.framed();

    // Handle requests sequentially to bound per-connection resource usage.
    loop {
        let bytes = match optional_timeout(stream_timeout, async {
            if !reader.wait().await? {
                return Ok(None);
            }
            reader.read().await.map(Some)
        })
        .await
        {
            Ok(Ok(Some(bytes))) => bytes,
            Ok(Ok(None)) => break,
            Ok(Err(error)) => {
                debug!(%src_addr, %protocol, %error, "error in request stream");
                return Err(error);
            }
            Err(_) => {
                debug!(%src_addr, %protocol, "timeout elapsed on stream");
                break;
            }
        };

        let Some((info, reporter)) = cx.handle_request(bytes, src_addr, protocol).await else {
            continue;
        };

        writer.feed(&info.bytes).inspect_err(
            |error| warn!(%src_addr, %protocol, %error, "failed to encode response"),
        )?;
        writer
            .flush()
            .await
            .inspect_err(|error| warn!(%src_addr, %protocol, %error, "failed to send response"))?;

        reporter.report(&info.header);
    }

    let _ = writer.close().await;
    Ok(())
}
