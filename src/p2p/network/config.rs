// Iroh client configuration.
//
// Centralizes all configuration options for the native Iroh client.
// Focuses on iroh-blobs (storage) and iroh-gossip (pubsub).
// Uses discovery via n0 (Pkarr/DNS) or mDNS.

use iroh::EndpointId as NodeId;
use iroh::RelayUrl;
use iroh_blobs::store::{ProtectCb, ProtectOutcome};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Complete configuration for the Iroh client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    /// Enables PubSub functionality (iroh-gossip).
    pub enable_pubsub: bool,

    /// Path where Iroh data is stored (blobs + docs).
    pub data_store_path: Option<PathBuf>,

    /// Port for the Iroh endpoint (0 = random port). Validated but never bound —
    /// the endpoint binds a fixed port only through `bind_port`.
    pub port: u16,

    /// The UDP port the endpoint binds, on `0.0.0.0` and `[::]` — `None` (and
    /// `Some(0)`) lets the OS pick one at random.
    ///
    /// An explicit opt-in and deliberately NOT `port`: `production()` has always
    /// set `port: 4001`, and honouring that field would make every production
    /// configuration bind 4001 from one release to the next. `None` in every
    /// preset, so nothing binds a fixed port unless its caller asked for one.
    /// What asks is a closed deployment: with discovery off, peers reach this
    /// node only at the addresses stated in advance, and a random port is no
    /// address anyone can state.
    #[serde(default)]
    pub bind_port: Option<u16>,

    /// Known peers to connect to initially.
    pub known_peers: Vec<NodeId>,

    /// Enables discovery via n0.computer (Pkarr + DNS).
    pub enable_discovery_n0: bool,

    /// Enables discovery via mDNS (local network).
    pub enable_discovery_mdns: bool,

    /// This network's own relays (`RN` §2) — each with the token it admits by.
    /// Read only when `enable_discovery_n0` is off, and `validate()` refuses the two
    /// together. Empty in every preset: nothing changes for a caller naming none.
    #[serde(default)]
    pub relays: Vec<RelaySpec>,

    /// The name resolution of the endpoint (noosphere `PT` §3.1): iroh asks it for
    /// every relay host, again at every attempt, so a check of the addresses behind
    /// a name sits here. `None` in every preset: iroh takes the system's. Not
    /// serialized — a resolver is no configuration value.
    #[serde(skip)]
    pub dns_resolver: Option<iroh::dns::DnsResolver>,

    /// The TLS crypto provider of the endpoint (noosphere `PQ` F2), and with it the
    /// key exchange groups it offers. It governs all TLS of the endpoint: the
    /// connections to peers, and the HTTPS to relays and pkarr, so a relay whose TLS
    /// end lacks every group of it is not reached. `None` — iroh decides; the
    /// requirement is the caller's. `None` in every preset. Not serialized — a
    /// provider is no configuration value.
    #[serde(skip)]
    pub crypto_provider: Option<std::sync::Arc<rustls::crypto::CryptoProvider>>,

    /// Iroh networking settings.
    pub network: NetworkConfig,

    /// Storage settings (iroh-blobs).
    pub storage: StorageConfig,

    /// Gossip settings (iroh-gossip).
    pub gossip: GossipConfig,

    /// Garbage collection of the blob store. `None` in every preset: the store
    /// opens as it always did and no GC run ever happens. Not serialized — a
    /// callback is no configuration value.
    #[serde(skip)]
    pub gc: Option<GcSetup>,

    /// Protocols the caller serves next to the built-in ALPNs, each as its
    /// ALPN with the handler that accepts it. Empty in every preset. The
    /// router registers them after gossip, blobs, docs and the ticket
    /// exchange (`initialize_node`). Not serialized — a handler is no
    /// configuration value; an `Arc` because the config is `Clone`.
    #[serde(skip)]
    pub extra_protocols: Vec<(Vec<u8>, Arc<dyn iroh::protocol::DynProtocolHandler>)>,
}

/// Blob-store garbage collection, as the caller sets it up (`ClientConfig::gc`).
#[derive(Debug, Clone)]
pub struct GcSetup {
    /// The pause between two GC runs.
    pub interval: Duration,
    /// What a run keeps beyond tags and temp tags — filled once the caller
    /// knows it, after the store has opened.
    pub protect: ProtectSlot,
}

/// A protect callback bound LATE: the store opens (and its GC loop starts)
/// before the caller can say what to protect, because that answer needs the
/// docs engine standing on the very store.
///
/// Fail-closed while empty: [`Self::as_cb`] answers `ProtectOutcome::Abort`,
/// so a run before [`Self::fill`] deletes nothing.
#[derive(Clone, Default)]
pub struct ProtectSlot(Arc<OnceLock<ProtectCb>>);

impl ProtectSlot {
    /// An empty slot.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind `cb`. Once only: a second fill hands `cb` back.
    pub fn fill(&self, cb: ProtectCb) -> Result<(), ProtectCb> {
        self.0.set(cb)
    }

    /// The callback the store is given: it forwards to the filled one and
    /// aborts the run while the slot is empty.
    pub fn as_cb(&self) -> ProtectCb {
        let slot = Arc::clone(&self.0);
        Arc::new(move |live| match slot.get() {
            Some(cb) => cb(live),
            None => Box::pin(async { ProtectOutcome::Abort }),
        })
    }
}

impl std::fmt::Debug for ProtectSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectSlot")
            .field("filled", &self.0.get().is_some())
            .finish()
    }
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            enable_pubsub: true,
            data_store_path: Some(PathBuf::from("./iroh_data")),
            port: 0, // Random port.
            bind_port: None,
            known_peers: vec![],
            enable_discovery_n0: true,   // Discovery via Pkarr/DNS.
            enable_discovery_mdns: true, // Local discovery.
            relays: Vec::new(),
            dns_resolver: None,
            crypto_provider: None,
            network: NetworkConfig::default(),
            storage: StorageConfig::default(),
            gossip: GossipConfig::default(),
            gc: None,
            extra_protocols: Vec::new(),
        }
    }
}

impl ClientConfig {
    /// Creates a minimal configuration for development.
    pub fn development() -> Self {
        Self {
            enable_pubsub: true,
            data_store_path: Some("./tmp/iroh_dev".into()),
            port: 0, // Random port.
            bind_port: None,
            known_peers: vec![],
            enable_discovery_n0: false,  // Disabled for local dev.
            enable_discovery_mdns: true, // Local discovery only.
            relays: Vec::new(),
            dns_resolver: None,
            crypto_provider: None,
            network: NetworkConfig::development(),
            storage: StorageConfig::development(),
            gossip: GossipConfig::development(),
            gc: None,
            extra_protocols: Vec::new(),
        }
    }

    /// Creates a configuration for production.
    pub fn production() -> Self {
        Self {
            enable_pubsub: true,
            data_store_path: Some("/var/lib/iroh".into()),
            port: 4001,                  // Fixed port for production.
            bind_port: None,             // `port` is not bound; see `bind_port`.
            known_peers: vec![],         // Would be populated with peers.
            enable_discovery_n0: true,   // Global discovery via n0.computer.
            enable_discovery_mdns: true, // Local discovery as well.
            relays: Vec::new(),
            dns_resolver: None,
            crypto_provider: None,
            network: NetworkConfig::production(),
            storage: StorageConfig::production(),
            gossip: GossipConfig::production(),
            gc: None,
            extra_protocols: Vec::new(),
        }
    }

    /// Configuration for testing only.
    pub fn testing() -> Self {
        Self {
            enable_pubsub: true,
            data_store_path: None, // In-memory.
            port: 0,               // Random port.
            bind_port: None,
            known_peers: vec![],
            enable_discovery_n0: false,
            enable_discovery_mdns: false,
            relays: Vec::new(),
            dns_resolver: None,
            crypto_provider: None,
            network: NetworkConfig::testing(),
            storage: StorageConfig::testing(),
            gossip: GossipConfig::testing(),
            gc: None,
            extra_protocols: Vec::new(),
        }
    }

    /// Enables offline mode (no networking).
    pub fn offline() -> Self {
        Self {
            enable_pubsub: false,
            enable_discovery_n0: false,
            enable_discovery_mdns: false,
            ..Self::development()
        }
    }

    /// Adds a known peer for the initial connection.
    pub fn add_known_peer(&mut self, peer: NodeId) {
        if !self.known_peers.contains(&peer) {
            self.known_peers.push(peer);
        }
    }

    /// Sets the Iroh endpoint port.
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Sets the storage path.
    pub fn with_data_path<P: Into<PathBuf>>(mut self, path: P) -> Self {
        self.data_store_path = Some(path.into());
        self
    }

    /// Validates the configuration.
    pub fn validate(&self) -> Result<(), String> {
        // Check the consistency of the Iroh configuration.

        // Validate the port.
        // Port 0 is valid (random); ports < 1024 require privileges.
        if self.port > 0 && self.port < 1024 {
            return Err("Port < 1024 requires administrator privileges".to_string());
        }

        // Validate the storage path if provided.
        if let Some(path) = &self.data_store_path
            && path.as_os_str().is_empty()
        {
            return Err("Storage path cannot be empty".to_string());
        }

        // Validate the storage settings.
        if self.storage.max_cache_size == 0 {
            return Err("Cache size cannot be zero".to_string());
        }

        // One source per question (`RN` §2): with n0 on, `initialize_node` builds
        // `presets::N0` and never reads `relays`, so a configuration naming both
        // would promise relays it does not use.
        if self.enable_discovery_n0 && !self.relays.is_empty() {
            return Err(
                "enable_discovery_n0 together with relays: two sources for one question"
                    .to_string(),
            );
        }

        Ok(())
    }

    /// Returns whether persistent storage is used (vs. in-memory).
    pub fn uses_persistent_storage(&self) -> bool {
        self.data_store_path.is_some()
    }

    /// Returns whether any built-in address lookup is enabled: n0 or mDNS. A lookup
    /// the caller adds to the endpoint after bind (the Mainline DHT, `EV` §5.3) is
    /// not counted here.
    pub fn has_discovery_enabled(&self) -> bool {
        self.enable_discovery_n0 || self.enable_discovery_mdns
    }
}

/// One relay a node uses, and the token it is admitted by (`RN` §2).
///
/// The token travels as `Authorization: Bearer` (`iroh::RelayConfig::with_auth_token`),
/// NOT in the URL: a relay URL is published with every node's address record (n0's
/// pkarr record, `url.to_string()`, iroh-dns 1.3.0 `endpoint_info.rs`; or the
/// Mainline DHT record, `EV` §5.3), so a `?token=` there would stand in public.
/// `Debug` prints `<redacted>` in its place.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySpec {
    /// Where the relay is dialled.
    pub url: RelayUrl,
    /// The `access.shared_token` the relay admits by, if it asks for one.
    #[serde(default)]
    pub auth_token: Option<String>,
}

impl RelaySpec {
    /// The iroh relay entry: no QUIC address discovery (`RN` §1.3), the token in a
    /// header.
    pub fn relay_config(&self) -> iroh::RelayConfig {
        let config = iroh::RelayConfig::new(self.url.clone(), None);
        match &self.auth_token {
            Some(token) => config.with_auth_token(token.clone()),
            None => config,
        }
    }
}

impl std::fmt::Debug for RelaySpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelaySpec")
            .field("url", &self.url)
            .field("auth_token", &self.auth_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Iroh-specific networking settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Timeout for endpoint connections.
    pub connection_timeout: Duration,

    /// Maximum number of simultaneous peers.
    pub max_peers_per_session: usize,

    /// Network I/O buffer size (bytes).
    pub io_buffer_size: usize,

    /// Keep-alive interval for connections.
    pub keepalive_interval: Duration,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            connection_timeout: Duration::from_secs(30),
            max_peers_per_session: 100,
            io_buffer_size: 64 * 1024, // 64KB
            keepalive_interval: Duration::from_secs(60),
        }
    }
}

impl NetworkConfig {
    pub fn development() -> Self {
        Self {
            connection_timeout: Duration::from_secs(10),
            max_peers_per_session: 10,
            io_buffer_size: 16 * 1024, // 16 KB
            keepalive_interval: Duration::from_secs(30),
        }
    }

    pub fn production() -> Self {
        Self {
            connection_timeout: Duration::from_secs(60),
            max_peers_per_session: 1000,
            io_buffer_size: 128 * 1024, // 128 KB
            keepalive_interval: Duration::from_secs(120),
        }
    }

    pub fn testing() -> Self {
        Self {
            connection_timeout: Duration::from_secs(5),
            max_peers_per_session: 5,
            io_buffer_size: 8 * 1024, // 8KB
            keepalive_interval: Duration::from_secs(15),
        }
    }
}

/// Storage settings (iroh-blobs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    /// Enables an in-memory cache for blobs.
    pub enable_memory_cache: bool,

    /// Maximum in-memory cache size (bytes).
    pub max_cache_size: usize,

    /// Maximum size of an individual blob (bytes).
    pub max_blob_size: usize,

    /// Superseded and read by nothing: the blob store collects garbage only
    /// when `ClientConfig::gc` is set, with that setup's interval and protect
    /// slot. Kept for the (de)serialized shape of this struct.
    pub enable_gc: bool,

    /// Superseded and read by nothing, as `enable_gc`: the interval a GC runs
    /// at is `GcSetup`'s, in `ClientConfig::gc`.
    pub gc_interval: Duration,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            enable_memory_cache: true,
            max_cache_size: 100 * 1024 * 1024, // 100 MB
            max_blob_size: 10 * 1024 * 1024,   // 10 MB per blob
            enable_gc: true,
            gc_interval: Duration::from_secs(3600), // 1 hour
        }
    }
}

impl StorageConfig {
    pub fn development() -> Self {
        Self {
            enable_memory_cache: true,
            max_cache_size: 10 * 1024 * 1024, // 10 MB
            max_blob_size: 5 * 1024 * 1024,   // 5 MB per blob
            enable_gc: false,                 // Disabled for debugging.
            gc_interval: Duration::from_secs(3600),
        }
    }

    pub fn production() -> Self {
        Self {
            enable_memory_cache: true,
            max_cache_size: 1024 * 1024 * 1024, // 1 GB
            max_blob_size: 100 * 1024 * 1024,   // 100 MB per blob
            enable_gc: true,
            gc_interval: Duration::from_secs(1800), // 30 minutes
        }
    }

    pub fn testing() -> Self {
        Self {
            enable_memory_cache: false,
            max_cache_size: 1024 * 1024, // 1 MB
            max_blob_size: 512 * 1024,   // 512 KB per blob
            enable_gc: false,
            gc_interval: Duration::from_secs(3600),
        }
    }
}

/// Gossip settings (iroh-gossip).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GossipConfig {
    /// Maximum gossip message size (bytes).
    pub max_message_size: usize,

    /// Buffer size for message streams.
    pub message_buffer_size: usize,

    /// Timeout for gossip operations.
    pub operation_timeout: Duration,

    /// Heartbeat interval of the gossip protocol.
    pub heartbeat_interval: Duration,

    /// Maximum number of simultaneous topics.
    pub max_topics: usize,
}

impl Default for GossipConfig {
    fn default() -> Self {
        Self {
            max_message_size: 1024 * 1024, // 1MB
            message_buffer_size: 1000,
            operation_timeout: Duration::from_secs(30),
            heartbeat_interval: Duration::from_secs(1),
            max_topics: 100,
        }
    }
}

impl GossipConfig {
    pub fn development() -> Self {
        Self {
            max_message_size: 64 * 1024, // 64KB
            message_buffer_size: 100,
            operation_timeout: Duration::from_secs(10),
            heartbeat_interval: Duration::from_secs(2),
            max_topics: 10,
        }
    }

    pub fn production() -> Self {
        Self {
            max_message_size: 10 * 1024 * 1024, // 10MB
            message_buffer_size: 10000,
            operation_timeout: Duration::from_secs(60),
            heartbeat_interval: Duration::from_millis(500),
            max_topics: 1000,
        }
    }

    pub fn testing() -> Self {
        Self {
            max_message_size: 1024 * 1024, // 1 MB - must support multiple serialized entries
            message_buffer_size: 10,
            operation_timeout: Duration::from_secs(5),
            heartbeat_interval: Duration::from_secs(5),
            max_topics: 5,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = ClientConfig::default();
        assert!(config.enable_pubsub);
        assert!(config.enable_discovery_n0);
        assert!(config.enable_discovery_mdns);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_development_config() {
        let config = ClientConfig::development();
        assert!(config.enable_pubsub);
        assert!(!config.enable_discovery_n0); // Disabled for dev.
        assert!(config.enable_discovery_mdns);
        assert_eq!(config.port, 0); // Random port.
    }

    #[test]
    fn test_production_config() {
        let config = ClientConfig::production();
        assert!(config.enable_pubsub);
        assert!(config.enable_discovery_n0);
        assert!(config.enable_discovery_mdns);
        assert_eq!(config.port, 4001); // Fixed port.
    }

    #[test]
    fn test_testing_config() {
        let config = ClientConfig::testing();
        assert!(config.enable_pubsub);
        assert!(!config.enable_discovery_n0);
        assert!(!config.enable_discovery_mdns);
        assert_eq!(config.port, 0);
    }

    #[test]
    fn test_offline_config() {
        let config = ClientConfig::offline();
        assert!(!config.enable_pubsub);
        assert!(!config.enable_discovery_n0);
        assert!(!config.enable_discovery_mdns);
    }

    /// No preset binds a fixed port — not even `production()`, whose `port: 4001`
    /// stays inert. `bind_port` is an opt-in its caller states.
    #[test]
    fn no_preset_binds_a_fixed_port() {
        for (name, config) in [
            ("default", ClientConfig::default()),
            ("development", ClientConfig::development()),
            ("production", ClientConfig::production()),
            ("testing", ClientConfig::testing()),
            ("offline", ClientConfig::offline()),
        ] {
            assert_eq!(config.bind_port, None, "{name}() asks for a fixed port");
        }
    }

    #[test]
    fn test_config_validation() {
        let mut config = ClientConfig::default();

        // Valid configuration.
        assert!(config.validate().is_ok());

        // Privileged port (< 1024) that is not 0.
        config.port = 80;
        assert!(config.validate().is_err());

        // Port 0 (random) is valid.
        config.port = 0;
        assert!(config.validate().is_ok());

        // A normal port is valid.
        config.port = 4001;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_add_known_peer() {
        use iroh::SecretKey;

        let mut config = ClientConfig::default();
        let secret = SecretKey::generate();
        let peer = secret.public();

        config.add_known_peer(peer);
        assert!(config.known_peers.contains(&peer));

        // Should not duplicate.
        config.add_known_peer(peer);
        assert_eq!(config.known_peers.len(), 1);
    }

    #[test]
    fn test_with_data_path() {
        let config = ClientConfig::default().with_data_path("/custom/path");
        assert_eq!(config.data_store_path, Some(PathBuf::from("/custom/path")));
    }

    #[test]
    fn test_with_port() {
        let config = ClientConfig::default().with_port(8080);
        assert_eq!(config.port, 8080);
    }

    #[test]
    fn test_persistent_storage_detection() {
        // With persistent storage.
        let persistent_config = ClientConfig::development();
        assert!(persistent_config.uses_persistent_storage());

        // In-memory.
        let memory_config = ClientConfig::testing();
        assert!(!memory_config.uses_persistent_storage());
    }

    #[test]
    fn test_discovery_detection() {
        // With discovery enabled.
        let with_discovery = ClientConfig::default();
        assert!(with_discovery.has_discovery_enabled());

        // Without discovery.
        let without_discovery = ClientConfig::offline();
        assert!(!without_discovery.has_discovery_enabled());
    }

    /// `RN` §2: the token never reaches a `Debug` line.
    #[test]
    fn a_relay_spec_never_prints_its_token() {
        let spec = RelaySpec {
            url: "https://relay.example.org".parse().unwrap(),
            auth_token: Some("fence".into()),
        };
        let shown = format!("{spec:?}");
        assert!(!shown.contains("fence"), "{shown}");
        assert!(shown.contains("relay.example.org"), "{shown}");
    }

    /// `RN` §2: no preset names an own service — nothing changes for its callers.
    #[test]
    fn no_preset_names_a_relay_or_a_lookup_service() {
        for (name, config) in [
            ("default", ClientConfig::default()),
            ("development", ClientConfig::development()),
            ("production", ClientConfig::production()),
            ("testing", ClientConfig::testing()),
            ("offline", ClientConfig::offline()),
        ] {
            assert!(config.relays.is_empty(), "{name}() names a relay");
        }
    }

    /// `RN` §2: n0 beside an own service is two sources for one question.
    #[test]
    fn n0_beside_a_named_service_fails_validation() {
        let mut with_relay = ClientConfig::production();
        with_relay.relays = vec![RelaySpec {
            url: "https://relay.example.org".parse().unwrap(),
            auth_token: None,
        }];
        assert!(with_relay.validate().is_err());
        with_relay.enable_discovery_n0 = false;
        assert!(with_relay.validate().is_ok());
    }

    /// No preset collects garbage: the store opens as it always did.
    #[test]
    fn no_preset_sets_up_gc() {
        for config in [
            ClientConfig::default(),
            ClientConfig::development(),
            ClientConfig::production(),
            ClientConfig::testing(),
            ClientConfig::offline(),
        ] {
            assert!(config.gc.is_none());
        }
    }

    /// An empty slot aborts the run; a filled one is called, and only once
    /// filled.
    #[tokio::test]
    async fn an_unfilled_protect_slot_aborts_and_a_filled_one_is_called() {
        let slot = ProtectSlot::new();
        let cb = slot.as_cb();
        let mut live = std::collections::HashSet::new();
        assert!(matches!(cb(&mut live).await, ProtectOutcome::Abort));
        assert!(live.is_empty());

        let kept = iroh_blobs::Hash::new(b"kept");
        let filled: ProtectCb = Arc::new(move |live| {
            live.insert(kept);
            Box::pin(async { ProtectOutcome::Continue })
        });
        assert!(slot.fill(filled.clone()).is_ok());
        assert!(slot.fill(filled).is_err(), "a slot is filled once");
        assert!(matches!(cb(&mut live).await, ProtectOutcome::Continue));
        assert!(live.contains(&kept));
        assert_eq!(format!("{slot:?}"), "ProtectSlot { filled: true }");
    }
}
