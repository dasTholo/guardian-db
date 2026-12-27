//! A peer may hold more gossip streams open to a node than QUIC's default of 100:
//! iroh-gossip keeps one open for every topic the two share.

use std::time::Duration;

use guardian_db::p2p::network::client::IrohClient;
use guardian_db::p2p::network::config::ClientConfig;
use iroh::Endpoint;

/// More than the 100 streams QUIC allows a peer by default.
const STREAMS: usize = 120;

async fn node() -> (IrohClient, tempfile::TempDir) {
    let dir = tempfile::TempDir::new().unwrap();
    let mut config = ClientConfig::testing();
    config.data_store_path = Some(dir.path().to_path_buf());
    (IrohClient::new(config).await.unwrap(), dir)
}

async fn endpoint(client: &IrohClient) -> Endpoint {
    client
        .backend()
        .get_endpoint()
        .await
        .unwrap()
        .read()
        .await
        .clone()
        .expect("the endpoint bound")
}

#[tokio::test]
async fn a_peer_opens_more_gossip_streams_than_the_quic_default() {
    let (a, _da) = node().await;
    let (b, _db) = node().await;
    let connection = endpoint(&b)
        .await
        .connect(endpoint(&a).await.addr(), iroh_gossip::ALPN)
        .await
        .expect("B reached A");
    let mut streams = Vec::new();
    for number in 1..=STREAMS {
        let stream = tokio::time::timeout(Duration::from_secs(5), connection.open_uni())
            .await
            .unwrap_or_else(|_| panic!("no stream {number} within 5 s"))
            .expect("the connection stands");
        streams.push(stream);
    }
    drop(streams);
    b.shutdown().await.unwrap();
    a.shutdown().await.unwrap();
}
