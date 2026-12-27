use color_eyre::Result;
use sthp::proxy_request;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Duration};

// Act as both the SOCKS5 server and the HTTP origin so the test works offline.
async fn serve_upstream(listener: TcpListener) -> Result<()> {
    let (mut stream, _) = listener.accept().await?;
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).await?;

    let mut target = [0; 19];
    stream.read_exact(&mut target).await?;
    assert_eq!(&target, b"\x05\x01\x00\x03\x0cexample.test\x00\x50");
    stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80]).await?;

    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    reader.read_line(&mut request).await?;
    assert_eq!(request, "GET /path HTTP/1.1\r\n");
    while !request.ends_with("\r\n\r\n") {
        assert_ne!(reader.read_line(&mut request).await?, 0);
    }
    reader
        .get_mut()
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
        .await?;
    Ok(())
}

#[tokio::test]
async fn forwards_http_through_socks5() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let socks_addr = upstream.local_addr()?;
        let server = tokio::spawn(serve_upstream(upstream));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut client = TcpStream::connect(listener.local_addr()?).await?;
        let (stream, peer) = listener.accept().await?;
        proxy_request(stream, peer, socks_addr, None, None, None).await?;

        client.write_all(b"GET http://example.test/path HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n").await?;
        let mut response = String::new();
        client.read_to_string(&mut response).await?;
        server.await??;
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.ends_with("\r\n\r\nOK"), "{response}");
        Ok::<_, color_eyre::Report>(())
    })
    .await?
}
