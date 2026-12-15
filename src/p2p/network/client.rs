// High-level Guardian DB API client.
//
// This module provides a simplified interface for using Guardian DB, focusing on:
// - Factory methods for different environments
// - Convenient helper methods (add_bytes, get_channel_id)
// - Subsystem integration (docs, blobs, document stores)
// - Local PubSub (in-process only, not distributed over the network)
//
// For direct access to the backend's optimized features (cache, connection pool,
// performance monitor, etc.), use IrohBackend directly via backend().

use crate::guardian::error::{GuardianError, Result};
use crate::p2p::network::{config::ClientConfig, types::*};
use iroh::{EndpointId as NodeId, SecretKey};
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

/// High-level Guardian DB API client.
///
/// Provides:
/// - Convenient factory methods for different environments
/// - Useful helpers (add_bytes, get_channel_id)
/// - Subsystem integration (docs, blobs, document stores)
///
/// For low-level operations and access to optimizations (cache, connection pool,
/// performance monitor, key synchronizer), use `backend()` to obtain the IrohBackend.
/// For P2P communication, use EpidemicPubSub via backend.create_pubsub_interface().
#[derive(Clone)]
pub struct IrohClient {
    /// Optimized Iroh backend (accessed via backend() for advanced operations).
    backend: Arc<crate::p2p::network::core::IrohBackend>,
    /// Client configuration.
    config: ClientConfig,
    /// Node ID (Iroh NodeId).
    node_id: NodeId,
    /// Node secret key (Iroh SecretKey).
    secret_key: SecretKey,
    /// iroh-docs client for distributed KV stores (optional).
    docs_client: Arc<RwLock<Option<crate::p2p::network::core::docs::WillowDocs>>>,
    /// iroh-blobs client for content-addressed storage (optional).
    blobs_client: Arc<RwLock<Option<crate::p2p::network::core::blobs::BlobStore>>>,
}

impl IrohClient {
    /// Creates a new Guardian DB client instance.
    ///
    /// Initializes the optimized backend and prepares optional subsystems.
    pub async fn new(config: ClientConfig) -> Result<Self> {
        // Validate the configuration.
        config
            .validate()
            .map_err(|e| GuardianError::Other(format!("Invalid configuration: {}", e)))?;

        info!("Initializing Guardian DB client");

        // Create the optimized Iroh backend first.
        let backend = Arc::new(crate::p2p::network::core::IrohBackend::new(&config).await?);

        // Get the NodeId from the backend (it loads or generates the persistent key).
        let node_info = backend.id().await?;
        let node_id = node_info.id;

        // Get the secret_key from the backend to keep consistency.
        let secret_key = backend.secret_key().clone();

        info!("NodeId: {}", node_id);

        let client = Self {
            backend,
            config: config.clone(),
            node_id,
            secret_key,
            docs_client: Arc::new(RwLock::new(None)),
            blobs_client: Arc::new(RwLock::new(None)),
        };

        // Initialize iroh-blobs automatically using the backend's shared store.
        if config.data_store_path.is_some() {
            match client.init_blobs().await {
                Ok(_) => info!("✓ iroh-blobs initialized with shared store"),
                Err(e) => {
                    warn!("Warning: iroh-blobs not initialized: {}", e);
                    debug!("  Use init_blobs() manually if needed");
                }
            }
        }

        info!("✓ Guardian DB client initialized");
        Ok(client)
    }

    /// Creates an instance with the default configuration.
    pub async fn default() -> Result<Self> {
        Self::new(ClientConfig::default()).await
    }

    /// Creates an instance for development.
    pub async fn development() -> Result<Self> {
        Self::new(ClientConfig::development()).await
    }

    /// Creates an instance for production.
    pub async fn production() -> Result<Self> {
        Self::new(ClientConfig::production()).await
    }

    /// Creates an instance for testing.
    pub async fn testing() -> Result<Self> {
        Self::new(ClientConfig::testing()).await
    }

    /// Creates an instance using an existing Iroh backend.
    pub async fn new_with_backend(
        backend: Arc<crate::p2p::network::core::IrohBackend>,
    ) -> Result<Self> {
        let config = ClientConfig::default();

        // Generate a key and NodeId using Iroh.
        let secret_key = SecretKey::generate();
        let node_id = secret_key.public();

        Ok(Self {
            backend,
            config,
            node_id,
            secret_key,
            docs_client: Arc::new(RwLock::new(None)),
            blobs_client: Arc::new(RwLock::new(None)),
        })
    }

    // ==================== Backend Access ====================

    /// Returns a reference to the optimized Iroh backend.
    ///
    /// Use it for direct access to:
    /// - Intelligent cache: `backend.optimized_cache`
    /// - Connection pool: `backend.list_active_connections()`
    /// - Performance monitor: `backend.get_performance_metrics()`
    /// - Key synchronizer: `backend.sync_key_with_peers()`
    /// - Networking metrics: `backend.get_networking_metrics()`
    ///
    /// # Example
    /// ```no_run
    /// # use guardian_db::p2p::network::IrohClient;
    /// # use guardian_db::guardian::error::Result;
    /// # async fn example() -> Result<()> {
    /// let client = IrohClient::development().await?;
    ///
    /// // Direct access to the optimized backend.
    /// let backend = client.backend();
    /// let report = backend.generate_performance_report().await;
    /// println!("{}", report);
    /// # Ok(())
    /// # }
    /// ```
    pub fn backend(&self) -> &Arc<crate::p2p::network::core::IrohBackend> {
        &self.backend
    }

    /// Returns whether the node is online.
    pub async fn is_online(&self) -> bool {
        self.backend.is_online().await
    }

    // ==================== Helper Methods (Value-Added) ====================

    /// Helper: Adds Vec<u8> data to the backend.
    ///
    /// Converts Vec<u8> into AsyncRead automatically.
    ///
    /// # Example
    /// ```no_run
    /// # use guardian_db::p2p::network::IrohClient;
    /// # use guardian_db::guardian::error::Result;
    /// # async fn example() -> Result<()> {
    /// let client = IrohClient::development().await?;
    /// let data = b"Hello, Guardian!".to_vec();
    /// let response = client.add_bytes(data).await?;
    /// println!("Hash: {}", response.hash);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn add_bytes(&self, data: Vec<u8>) -> Result<AddResponse> {
        struct BytesReader {
            data: Vec<u8>,
            pos: usize,
        }

        impl tokio::io::AsyncRead for BytesReader {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                let remaining = self.data.len() - self.pos;
                let to_read = std::cmp::min(remaining, buf.remaining());

                if to_read == 0 {
                    return std::task::Poll::Ready(Ok(()));
                }

                buf.put_slice(&self.data[self.pos..self.pos + to_read]);
                self.pos += to_read;

                std::task::Poll::Ready(Ok(()))
            }
        }

        let reader = BytesReader { data, pos: 0 };
        let pinned_data = Pin::new(Box::new(reader));
        self.backend.add(pinned_data).await
    }

    /// Helper: Adds `Vec<u8>` data under the named tag `tag`.
    ///
    /// Unlike [`Self::add_bytes`], which leaves a fresh `auto-<timestamp>` tag
    /// per call, this is idempotent: adding the same bytes under the same name
    /// again leaves one tag (see `IrohBackend::add_named`).
    pub async fn add_bytes_named(&self, data: Vec<u8>, tag: &str) -> Result<AddResponse> {
        self.backend.add_named(data.into(), tag).await
    }

    /// Helper: Retrieves data from the backend and reads it into a Vec<u8>.
    ///
    /// # Example
    /// ```no_run
    /// # use guardian_db::p2p::network::IrohClient;
    /// # use guardian_db::guardian::error::Result;
    /// # async fn example() -> Result<()> {
    /// let client = IrohClient::development().await?;
    /// let hash = "..."; // content hash
    /// let data = client.cat_bytes(hash).await?;
    /// println!("Retrieved {} bytes", data.len());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn cat_bytes(&self, hash: &str) -> Result<Vec<u8>> {
        let mut reader = self.backend.cat(hash).await?;
        let mut data = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut data).await?;
        Ok(data)
    }

    /// Helper: Generates a unique ID for a peer-to-peer communication channel.
    ///
    /// Format: `/guardian-db/one-on-one-channel/1/{peer1}/{peer2}` (sorted)
    pub fn get_channel_id(&self, other_peer: &NodeId) -> String {
        let mut channel_id_peers = [self.node_id.to_string(), other_peer.to_string()];
        channel_id_peers.sort();
        format!(
            "/guardian-db/one-on-one-channel/1/{}",
            channel_id_peers.join("/")
        )
    }

    // ==================== Getters and Information ====================

    /// Returns the current configuration.
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Returns the node ID (Iroh NodeId).
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Returns the node secret key (Iroh SecretKey).
    pub fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }

    /// Returns node information via the backend.
    pub async fn id(&self) -> Result<NodeInfo> {
        self.backend.id().await
    }

    /// Adds an EndpointAddr to the endpoint (useful for tests where discovery does not work).
    ///
    /// Iroh 1.0: the Endpoint::add_node_addr method was removed. The static address is
    /// registered via a MemoryLookup (formerly StaticProvider) added to the endpoint's
    /// address lookup services, from where resolve()/connect() can query it.
    pub async fn add_node_addr(&self, node_addr: iroh::EndpointAddr) -> Result<()> {
        let endpoint_arc = self.backend.get_endpoint().await?;
        let endpoint_lock = endpoint_arc.read().await;
        let endpoint = endpoint_lock
            .as_ref()
            .ok_or_else(|| GuardianError::Other("Endpoint not available".to_string()))?;

        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        lookup.add_endpoint_info(node_addr);
        endpoint
            .address_lookup()
            .map_err(|e| GuardianError::Other(format!("Address lookup unavailable: {}", e)))?
            .add(lookup);
        Ok(())
    }

    /// Records `node_id` as a known peer (a candidate for the automatic
    /// `DocTicket` exchange) and returns.
    ///
    /// It dials nothing: since iroh-gossip 0.102 `Gossip::handle_connection`
    /// takes only an accepted, server-side connection (n0-computer/iroh-gossip
    /// PR #185) and closes a connection ten seconds after its last stream.
    /// Gossip dials the peer only where a topic joins it — in
    /// `GuardianDB::connect_to_peer` that is the EventLog branch alone
    /// (`get_or_create_topic_with_peers`); a KeyValue or Document store returns
    /// there with no network contact (noosphere `IR` §3.3).
    ///
    /// It cannot fail today; the `Result` stays because this is public API.
    pub async fn connect_gossip(&self, node_id: NodeId) -> Result<()> {
        self.backend.note_known_peer(node_id).await;
        Ok(())
    }

    // ==================== Subsystem Integration ====================
    // iroh-docs methods.

    /// Initializes the iroh-docs client by obtaining Docs from the backend.
    ///
    /// # Returns
    /// Ok(()) if initialized successfully, Err on error
    pub async fn init_docs(&self) -> Result<()> {
        // Get the backend to pass to WillowDocs.
        let backend = self.backend.clone();

        let mut client = crate::p2p::network::core::docs::WillowDocs::new(backend).await?;

        // Initialize the default author.
        client.init_default_author().await?;

        // Store the client.
        let mut docs_guard = self.docs_client.write().await;
        *docs_guard = Some(client);

        info!("iroh-docs client initialized successfully");
        Ok(())
    }

    /// Returns a reference to the iroh-docs client if it is initialized.
    ///
    /// # Returns
    /// Some(WillowDocs) if initialized, None otherwise
    pub async fn docs_client(&self) -> Option<crate::p2p::network::core::docs::WillowDocs> {
        let guard = self.docs_client.read().await;
        (*guard).clone()
    }

    /// Returns whether the iroh-docs client is initialized.
    pub async fn has_docs_client(&self) -> bool {
        let guard = self.docs_client.read().await;
        guard.is_some()
    }

    // ==================== iroh-blobs methods ====================

    /// Initializes the iroh-blobs client using the backend's shared store.
    ///
    /// The iroh-blobs client now uses the IrohBackend's shared store,
    /// ensuring consistency and avoiding storage duplication.
    ///
    /// # Returns
    /// Ok(()) if initialized successfully, Err on error
    pub async fn init_blobs(&self) -> Result<()> {
        // Get the store from the backend.
        let store = self.backend.get_store_for_blobs().await?;

        // Get the endpoint for P2P blob download.
        let endpoint_arc = self.backend.get_endpoint().await?;
        let endpoint_lock = endpoint_arc.read().await;
        let endpoint = endpoint_lock.as_ref().cloned();
        drop(endpoint_lock);

        // Create the client with the shared store + P2P download.
        let client = if let Some(ep) = endpoint {
            info!("iroh-blobs client initialized with shared store + P2P download");
            crate::p2p::network::core::blobs::BlobStore::new_with_endpoint(store, ep)
        } else {
            info!("iroh-blobs client initialized with shared store (no P2P)");
            crate::p2p::network::core::blobs::BlobStore::new(store)
        };

        let mut blobs_guard = self.blobs_client.write().await;
        *blobs_guard = Some(client);

        Ok(())
    }

    /// Returns a reference to the iroh-blobs client if it is initialized.
    ///
    /// # Returns
    /// Some(BlobStore) if initialized, None otherwise
    pub async fn blobs_client(&self) -> Option<crate::p2p::network::core::blobs::BlobStore> {
        let guard = self.blobs_client.read().await;
        (*guard).clone()
    }

    /// Returns whether the iroh-blobs client is initialized.
    pub async fn has_blobs_client(&self) -> bool {
        let guard = self.blobs_client.read().await;
        guard.is_some()
    }

    // ==================== Document Store Factory ====================

    /// Creates a new GuardianDBDocumentStore instance.
    ///
    /// # Arguments
    /// * `identity` - Identity for operations on the store
    /// * `addr` - Store address
    /// * `options` - Store configuration options
    ///
    /// # Returns
    /// Ok(GuardianDBDocumentStore) on success
    ///
    /// # Example
    /// ```no_run
    /// use guardian_db::p2p::network::IrohClient;
    /// use guardian_db::p2p::network::config::ClientConfig;
    /// use guardian_db::log::identity::{DefaultIdentificator, Identificator};
    /// use guardian_db::traits::NewStoreOptions;
    /// use guardian_db::stores::document_store::default_store_opts_for_map;
    /// use guardian_db::guardian::error::Result;
    /// use guardian_db::address;
    /// use std::sync::Arc;
    ///
    /// # async fn example() -> Result<()> {
    /// let client = IrohClient::new(ClientConfig::development()).await?;
    ///
    /// // Create an identity.
    /// let mut identificator = DefaultIdentificator::new();
    /// let identity = Arc::new(identificator.create("user"));
    ///
    /// // Create an address from a string.
    /// let addr = Arc::new(address::parse("/guardiandb/zdpuAm...")?);
    ///
    /// // Configure options - use the helper function to create default options.
    /// let doc_opts = default_store_opts_for_map("_id");
    /// let options = NewStoreOptions {
    ///     store_specific_opts: Some(Box::new(doc_opts)),
    ///     ..Default::default()
    /// };
    ///
    /// let store = client.create_document_store(
    ///     identity,
    ///     addr,
    ///     options
    /// ).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn create_document_store(
        &self,
        identity: Arc<crate::log::identity::Identity>,
        addr: Arc<dyn crate::address::Address>,
        options: crate::traits::NewStoreOptions,
    ) -> Result<crate::stores::document_store::GuardianDBDocumentStore> {
        crate::stores::document_store::GuardianDBDocumentStore::new(
            Arc::new(self.clone()),
            identity,
            addr,
            options,
        )
        .await
    }

    /// Shuts down the client.
    pub async fn shutdown(&self) -> Result<()> {
        info!("Shutting down Guardian DB client");
        info!("Guardian DB client shut down successfully");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_client_creation() {
        let mut config = ClientConfig::development();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        config.data_store_path = Some(format!("./tmp/test_creation_{}", timestamp).into());
        let client = IrohClient::new(config).await;
        assert!(client.is_ok());
    }

    #[tokio::test]
    async fn test_client_online() {
        let mut config = ClientConfig::development();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        config.data_store_path = Some(format!("./tmp/test_online_{}", timestamp).into());
        let client = IrohClient::new(config).await.unwrap();
        assert!(client.is_online().await);
    }

    #[tokio::test]
    async fn test_blobs_client_initialization() {
        let mut config = ClientConfig::development();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_path = format!("./tmp/test_blobs_{}", timestamp);
        config.data_store_path = Some(data_path.into());
        let client = IrohClient::new(config).await.unwrap();

        // Check that blobs_client was initialized automatically.
        assert!(
            client.has_blobs_client().await,
            "blobs_client should be initialized automatically"
        );

        // Check that we can obtain a reference.
        let blobs = client.blobs_client().await;
        assert!(blobs.is_some(), "blobs_client() should return Some");
    }

    #[tokio::test]
    async fn test_blobs_client_manual_init() {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        let mut config = ClientConfig::development();
        let base_path = format!("./tmp/test_manual_blobs_{}", timestamp);
        config.data_store_path = Some(base_path.clone().into()); // The backend needs a data_path.

        let client = IrohClient::new(config).await.unwrap();

        // With data_store_path, blobs_client is already initialized automatically.
        assert!(
            client.has_blobs_client().await,
            "blobs_client should be initialized automatically when data_store_path is present"
        );

        // Re-initialization test (now uses the backend's store).
        let result = client.init_blobs().await;
        assert!(result.is_ok(), "Re-initialization should be allowed");
    }

    #[tokio::test]
    async fn test_add_bytes_helper() {
        let mut config = ClientConfig::development();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        config.data_store_path = Some(format!("./tmp/test_add_bytes_{}", timestamp).into());
        let client = IrohClient::new(config).await.unwrap();

        let test_data = b"Hello, Guardian!".to_vec();
        let response = client.add_bytes(test_data.clone()).await.unwrap();

        assert!(!response.hash.is_empty());
        assert_eq!(response.size_bytes().unwrap(), test_data.len());

        // Test cat_bytes helper
        let retrieved = client.cat_bytes(&response.hash).await.unwrap();
        assert_eq!(retrieved, test_data);
    }

    #[tokio::test]
    async fn test_backend_access() {
        let mut config = ClientConfig::development();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        config.data_store_path = Some(format!("./tmp/test_backend_{}", timestamp).into());
        let client = IrohClient::new(config).await.unwrap();

        // Test backend access
        let backend = client.backend();
        let report = backend.generate_performance_report().await;
        assert!(!report.is_empty());
    }

    #[tokio::test]
    async fn test_node_info() {
        let test_dir = format!("./tmp/iroh_test_info_{}", std::process::id());
        let mut config = ClientConfig::development();
        config.data_store_path = Some(test_dir.into());
        let client = IrohClient::new(config).await.unwrap();
        let info = client.id().await.unwrap();
        // The node_id should be consistent with the backend's NodeId.
        assert_eq!(info.id, client.node_id());
    }

    #[tokio::test]
    async fn test_get_channel_id() {
        let client = IrohClient::development().await.unwrap();
        let other_peer = SecretKey::generate().public();

        let channel_id = client.get_channel_id(&other_peer);
        assert!(channel_id.starts_with("/guardian-db/one-on-one-channel/1/"));

        // Should be deterministic.
        let channel_id2 = client.get_channel_id(&other_peer);
        assert_eq!(channel_id, channel_id2);
    }

    #[tokio::test]
    async fn test_error_handling() {
        let mut config = ClientConfig::development();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        config.data_store_path = Some(format!("./tmp/test_errors_{}", timestamp).into());
        let client = IrohClient::new(config).await.unwrap();

        // Test cat_bytes with non-existent hash
        let result = client.cat_bytes("invalid_hash").await;
        assert!(result.is_err());
    }

    /// The configuration's promise is kept: a node whose `ClientConfig` switched
    /// global discovery off binds an endpoint that speaks to no service outside
    /// this host.
    ///
    /// Written against the BOUND ENDPOINT and not against the builder, because a
    /// `Builder` offers no introspection. Two assertions, and the second is the one
    /// that carries the gate:
    ///
    /// 1. The address holds IP transports only. An endpoint built from
    ///    `presets::Minimal` carries no relay transport AT ALL —
    ///    `Builder::relay_mode` is what inserts one and `Minimal::apply` never calls
    ///    it — so a `TransportAddr::Relay` can never appear here. Necessary but weak
    ///    on its own: `Endpoint::addr`'s own doc says the relay lands in the address
    ///    only after the endpoint went online, so an N0 endpoint would pass this line
    ///    too if the test ran fast enough.
    /// 2. `Endpoint::online()` does not return. It waits for a connection to a home
    ///    relay, and without a relay transport there is no home relay to reach — so
    ///    the timeout below is not a race, it is the shape of the thing. An N0
    ///    endpoint reaches one within seconds.
    ///
    /// The N0 direction is deliberately NOT asserted in a test of its own: binding
    /// `production()` here would publish this host to n0.computer on every
    /// `cargo test`. What pins that half is `production_still_asks_for_both_lookup_services`
    /// below plus the one-time measurement in Plan 21 Task 2 Step 0, where this very
    /// test was run RED against the unpatched `initialize_node`.
    #[tokio::test]
    async fn a_discovery_free_configuration_binds_an_endpoint_with_no_outside_service() {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let mut config = ClientConfig::testing();
        config.data_store_path = Some(format!("./tmp/test_discovery_off_{}", timestamp).into());
        assert!(!config.enable_discovery_n0, "testing() asks for no n0 lookup");
        assert!(!config.enable_discovery_mdns, "testing() asks for no mDNS");

        let client = IrohClient::new(config).await.unwrap();
        let endpoint = client.backend().get_endpoint().await.unwrap();
        let endpoint = endpoint.read().await;
        let endpoint = endpoint.as_ref().expect("the endpoint bound");

        let addr = endpoint.addr();
        assert!(
            addr.addrs.iter().all(|a| a.is_ip()),
            "a configuration with both discovery flags off binds no relay transport, \
             but the address carries: {:?}",
            addr.addrs
        );

        let online = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            endpoint.online(),
        )
        .await;
        assert!(
            online.is_err(),
            "a configuration with global discovery off reached a home relay — \
             `initialize_node` is not reading `enable_discovery_n0`"
        );
    }

    /// The PRODUCTION half of the same rule, and it is a value test on purpose.
    ///
    /// `production()` is what a real deployment runs, and binding it in a unit test
    /// would publish this host to n0.computer on every `cargo test`. So what is
    /// pinned here is the CONTRACT `initialize_node` reads — both flags set — and the
    /// branch that reads it is pinned by the test above falling before the patch and
    /// passing after it.
    #[test]
    fn production_still_asks_for_both_lookup_services() {
        let config = ClientConfig::production();
        assert!(config.enable_discovery_n0, "production keeps global discovery");
        assert!(config.enable_discovery_mdns, "production keeps local discovery");
    }

    /// Answers every name with one fixed address.
    #[derive(Debug, Clone)]
    struct OneAddress(std::net::Ipv4Addr);

    type Found<T> = std::result::Result<iroh::dns::BoxIter<T>, iroh::dns::DnsError>;
    type Answer<T> = std::pin::Pin<Box<dyn Future<Output = Found<T>> + Send>>;

    impl iroh::dns::Resolver for OneAddress {
        fn lookup_ipv4(&self, _: String) -> Answer<std::net::Ipv4Addr> {
            let one = self.0;
            Box::pin(async move { Ok(Box::new(std::iter::once(one)) as iroh::dns::BoxIter<_>) })
        }
        fn lookup_ipv6(&self, _: String) -> Answer<std::net::Ipv6Addr> {
            Box::pin(async { Ok(Box::new(std::iter::empty()) as iroh::dns::BoxIter<_>) })
        }
        fn lookup_txt(&self, _: String) -> Answer<iroh::dns::TxtRecordData> {
            Box::pin(async { Ok(Box::new(std::iter::empty()) as iroh::dns::BoxIter<_>) })
        }
        fn clear_cache(&self) {}
        fn reset(&self) -> Box<dyn iroh::dns::Resolver> {
            Box::new(self.clone())
        }
    }

    /// The endpoint resolves through the resolver its caller brought, and no preset
    /// brings one.
    #[tokio::test]
    async fn the_endpoint_resolves_through_the_callers_resolver() {
        for preset in [
            ClientConfig::default(),
            ClientConfig::development(),
            ClientConfig::production(),
            ClientConfig::testing(),
            ClientConfig::offline(),
        ] {
            assert!(preset.dns_resolver.is_none());
        }
        let dir = tempfile::TempDir::new().unwrap();
        let one = std::net::Ipv4Addr::new(192, 0, 2, 1);
        let mut config = ClientConfig::testing();
        config.data_store_path = Some(dir.path().to_path_buf());
        config.dns_resolver = Some(iroh::dns::DnsResolver::custom(OneAddress(one)));
        let client = IrohClient::new(config).await.unwrap();
        let endpoint = client.backend().get_endpoint().await.unwrap();
        let endpoint = endpoint.read().await;
        let dns = endpoint.as_ref().unwrap().dns_resolver().unwrap();
        let limit = std::time::Duration::from_secs(5);
        let found = dns.lookup_ipv4("relay.example", limit).await.unwrap();
        assert_eq!(found.collect::<Vec<_>>(), [std::net::IpAddr::V4(one)]);
    }

    /// The endpoint offers the key exchange groups of the provider its caller brought and no
    /// other, and no preset brings one. `X25519` alone, because it is not iroh's own first choice.
    #[tokio::test]
    async fn the_endpoint_offers_the_groups_of_the_callers_provider() {
        for preset in [
            ClientConfig::default(),
            ClientConfig::development(),
            ClientConfig::production(),
            ClientConfig::testing(),
            ClientConfig::offline(),
        ] {
            assert!(preset.crypto_provider.is_none());
        }
        let mut one = rustls::crypto::CryptoProvider::clone(&iroh::tls::default_provider());
        one.kx_groups
            .retain(|group| group.name() == rustls::NamedGroup::X25519);
        let dir = tempfile::TempDir::new().unwrap();
        let mut config = ClientConfig::testing();
        config.data_store_path = Some(dir.path().to_path_buf());
        config.crypto_provider = Some(std::sync::Arc::new(one));
        let client = IrohClient::new(config).await.unwrap();
        let endpoint = client.backend().get_endpoint().await.unwrap();
        let endpoint = endpoint.read().await;
        let offered = endpoint.as_ref().unwrap().tls_config().crypto_provider();
        let names: Vec<_> = offered.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, [rustls::NamedGroup::X25519]);
    }

    /// Binds a discovery-free node with `bind_port` and returns the endpoint's
    /// bound sockets. The `TempDir` goes back too: dropping it early would delete
    /// the store under the running node.
    async fn bound_sockets_with(
        bind_port: Option<u16>,
    ) -> (Vec<std::net::SocketAddr>, IrohClient, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let mut config = ClientConfig::testing();
        config.data_store_path = Some(dir.path().to_path_buf());
        config.bind_port = bind_port;
        let client = IrohClient::new(config).await.unwrap();
        let endpoint = client.backend().get_endpoint().await.unwrap();
        let sockets = endpoint
            .read()
            .await
            .as_ref()
            .expect("the endpoint bound")
            .bound_sockets();
        (sockets, client, dir)
    }

    /// `bind_port` is bound, not merely validated: the endpoint's IPv4 socket
    /// sits on exactly that port, and nobody else can take it while the node
    /// runs. IPv6 is optional (`initialize_node`), so it is asserted only where
    /// the host gave one.
    ///
    /// The free port comes from the OS and is released a moment before the node
    /// binds it — a window another process could win, which would fail this test
    /// loudly rather than pass it wrongly.
    #[tokio::test]
    async fn a_configured_bind_port_is_the_port_the_endpoint_holds() {
        let port = std::net::UdpSocket::bind("0.0.0.0:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let (sockets, _client, _dir) = bound_sockets_with(Some(port)).await;

        assert!(
            sockets.iter().any(|s| s.is_ipv4() && s.port() == port),
            "bind_port {port} is not among the bound sockets: {sockets:?}"
        );
        assert!(
            sockets.iter().filter(|s| s.is_ipv6()).all(|s| s.port() == port),
            "the IPv6 socket went elsewhere than bind_port {port}: {sockets:?}"
        );
        assert!(
            std::net::UdpSocket::bind(("0.0.0.0", port)).is_err(),
            "port {port} is still free while the node runs"
        );
    }

    /// A port somebody else holds fails the start: IPv4 is required, so the node
    /// never moves silently to a port nobody looks at. Pins behaviour that
    /// already held, so it was green on first run.
    #[tokio::test]
    async fn a_taken_bind_port_fails_the_start() {
        let holder = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = holder.local_addr().unwrap().port();

        let dir = tempfile::TempDir::new().unwrap();
        let mut config = ClientConfig::testing();
        config.data_store_path = Some(dir.path().to_path_buf());
        config.bind_port = Some(port);
        let started = match IrohClient::new(config).await {
            Ok(client) => client.backend().get_endpoint().await.map(|_| client),
            Err(e) => Err(e),
        };

        assert!(
            started.is_err(),
            "the node started although port {port} is taken"
        );
        drop(holder);
    }

    /// `Some(0)` is the same as `None`: the OS picks, as before `bind_port`.
    #[tokio::test]
    async fn a_zero_bind_port_lets_the_os_pick() {
        let (sockets, _client, _dir) = bound_sockets_with(Some(0)).await;

        assert!(
            sockets.iter().any(|s| s.is_ipv4() && s.port() != 0),
            "no IPv4 socket bound: {sockets:?}"
        );
    }
}
