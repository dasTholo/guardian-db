use crate::access_control::acl_simple::SimpleAccessController;
use crate::access_control::traits::AccessController;
use crate::address::Address;
use crate::data_store::Datastore;
use crate::events::EventBus;
use crate::events::EventEmitter;
use crate::guardian::error::{GuardianError, Result};
use crate::log::identity::Identity;
use crate::log::lamport_clock::LamportClock;
use crate::p2p::network::client::IrohClient;
use crate::p2p::network::core::docs::WillowDocs;
use crate::stores::live_refresh::LiveTask;
use crate::stores::operation::Operation;
use crate::stores::payload_codec::{RecordCtx, SharedPayloadCodec, codec_or_identity};
use crate::traits::{
    CreateDocumentDBOptions, DocumentStoreGetOptions, NewStoreOptions, Placed, RawEntry, Store,
    StoreIndex, TracerWrapper,
};
use bytes::Bytes;
use futures::stream::{self, StreamExt};
use iroh_docs::{AuthorId, Capability, api::Doc, store::Query};
use opentelemetry::trace::{TracerProvider, noop::NoopTracerProvider};
use parking_lot::RwLock;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tracing::{Span, debug, info, instrument, warn};

/// Represents a generic document.
pub type Document = Value;

/// Cache key used to persist the iroh-docs document's NamespaceId.
const NAMESPACE_CACHE_KEY: &[u8] = b"_iroh_docs_doc_namespace_id";
/// Cache key used to persist whether this replica holds the namespace write secret.
/// Stored as a single byte: 1 = write-capable, 0 = read-only.
const WRITABLE_CACHE_KEY: &[u8] = b"_iroh_docs_doc_writable";

/// Key prefix of a raw image entry (`NZ` B6, N4): its content IS the image
/// bytes, not a document. The index refresh (`refresh_doc_index`) and
/// [`GuardianDBDocumentStore::query`] skip every key under it, so an image
/// never enters the RAM index and never reaches a JSON decode.
pub const IMG_PREFIX: &str = "img/";

/// How many blobs ONE index refresh or ONE prefix scan reads at the same time
/// (noosphere `SRA` §4). Per call and not per node: every store has a refresh
/// of its own and scans run beside it, so a node reads up to this many times
/// the calls in flight, and each call holds up to this many whole payloads
/// beside what it keeps and, in a scan, one copy per entry that shares a blob.
///
/// DIFFERENT blobs: within a call the same hash is never read twice at once
/// (`by_blob`). iroh-blobs queues 32 commands per hash and answers the next
/// one with `ResourceBusy` instead of letting it wait, so entries of equal
/// content read side by side made a few overlapping calls fail over a blob the
/// node holds. With one read per hash and call it takes more than 32 calls at
/// once, as it did when a call read one blob after the other.
const BLOB_READS_AT_ONCE: usize = 16;

/// Local in-memory index that mirrors the iroh-docs document state.
///
/// Updated atomically after each put/delete operation,
/// serving as a synchronous cache for StoreIndex queries.
pub struct DocumentStoreIndex {
    index: Arc<RwLock<HashMap<String, Vec<u8>>>>,
}

impl Default for DocumentStoreIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl DocumentStoreIndex {
    pub fn new() -> Self {
        Self {
            index: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn get_value(&self, key: &str) -> Option<Vec<u8>> {
        let guard = self.index.read();
        guard.get(key).cloned()
    }

    pub fn keys(&self) -> Vec<String> {
        let guard = self.index.read();
        guard.keys().cloned().collect()
    }

    pub fn insert(&self, key: String, value: Vec<u8>) {
        let mut guard = self.index.write();
        guard.insert(key, value);
    }

    pub fn remove(&self, key: &str) {
        let mut guard = self.index.write();
        guard.remove(key);
    }

    pub fn clear_all(&self) {
        let mut guard = self.index.write();
        guard.clear();
    }

    /// Drop every key not in `keep`, in ONE write — the pruning half of
    /// `refresh_in_place`, which never clears.
    pub fn retain_keys(&self, keep: &HashSet<&str>) {
        let mut guard = self.index.write();
        guard.retain(|key, _| keep.contains(key.as_str()));
    }

    /// Replace the whole map in ONE write.
    ///
    /// The reason it exists is that `clear_all` + refill is visible from
    /// the OUTSIDE as an empty index: between the clear and the last
    /// insert every reader sees a map that is missing keys it saw a
    /// moment ago, and for the duration of the first content fetch it
    /// sees nothing at all.
    ///
    /// LOCK LOAD GOES DOWN, not up, and it is worth saying because the
    /// opposite is the natural guess: this holds the write lock for a
    /// `HashMap` move where `clear_all` held it for a `clear` — both O(1)
    /// against the map size — while the REBUILD now runs outside any
    /// lock, where it used to take one per `insert`.
    ///
    /// The price is memory: the old map and the new one stand side by
    /// side while the rebuild runs. That is exactly what buys a
    /// continuously readable index, and it is the deliberate difference
    /// to `clear_all`.
    pub fn replace_all(&self, next: HashMap<String, Vec<u8>>) {
        let mut guard = self.index.write();
        *guard = next;
    }

    pub fn len(&self) -> usize {
        let guard = self.index.read();
        guard.len()
    }

    pub fn is_empty(&self) -> bool {
        let guard = self.index.read();
        guard.is_empty()
    }
}

/// Refreshes the in-memory index from the current state of the iroh-docs document.
/// Shared between `sync_index_from_docs` and the reactive live-sync task.
///
/// **`L7`:** this block opened with "IT CLEARS AND REFILLS, and that is a
/// MEASURED decision rather than the state nobody got round to changing".
/// It no longer clears — see IN PLACE below. The measurement that sentence
/// stood on still holds, and it is why the replacement is not the swap:
///
/// `LI` swapped this loop for
/// [`rebuild_from`] + [`DocumentStoreIndex::replace_all`], which removes
/// the window in which this index is empty, and then measured three
/// blocks of 60 suite runs at two gitlinks under one compiler: the swap
/// raised the loss rate from 10/60 to 28/60, deadline losses from 5/60 to
/// 17/60 (Fisher exact two-sided over the pooled point, p = 0.00072), and
/// an A-B-A repeat at the first point reproduced 5/60 hours later. The
/// suspicion that the host had drifted is refuted by that order:
/// low-high-low.
///
/// THE HYPOTHESIS, and it is a hypothesis rather than a measurement: this
/// form makes each key visible the moment its own `cat_bytes` returns, so
/// a reader waiting on one key can finish mid-rebuild. The swap makes NO
/// key visible until the WHOLE rebuild is done, and since the live-sync
/// task rebuilds on every remote event, a dense event stream pushes that
/// moment further and further back. The empty window is real — `LI T1`,
/// `T2` and `T3` hold it down — but trading it for a later-and-all-at-once
/// window measured worse. Whoever tries again should measure before
/// wiring it up: no gate here covers the CALLER, only the building block.
///
/// IN PLACE, NOT SWAPPED, and not the clear either (`LN §14.2` Task 25 (8),
/// user decision 2026-09-29). Each key is written the moment its own
/// `cat_bytes` returns, exactly as under the clear — the property the
/// hypothesis above credits the clear with is kept. What the clear added on
/// top is gone: every key absent until its fetch returned, and a key whose
/// fetch FAILED (`Error::Io`, the blob not local yet) absent for the whole
/// of that rebuild. That second absence is what `LN` F3 and F4 read as "the
/// store holds no such value". A failed fetch now keeps the key's previous
/// value — stale until the blob arrives, never absent; a key that had none
/// stays absent, as before. Keys leave only when the document no longer
/// holds them: missing from the snapshot, or a deletion marker
/// (`content_len() == 0`). That pruning runs BEFORE the first `await`, where
/// `clear_all` sat, so a local write during the loop survives it exactly as
/// it survived the clear: the local-write race is as narrow as it was, not
/// widened the way the swap widened it (`LI §10.9` finding 5).
///
/// UP TO [`BLOB_READS_AT_ONCE`] BLOBS ARE FETCHED AT ONCE (noosphere `SRA`
/// §4), and none of them twice at once: keys that name the same content share
/// one fetch, because the blob store refuses a read when too many ask for one
/// blob (see the constant). Every sentence above holds per key with that one
/// addition: a key is written when the fetch of ITS OWN blob returns, whatever
/// the other blobs do, and is never held back until the rest are there. A fetch
/// that fails costs the key it was made for the new value and no other key
/// anything: the next key of that blob asks again. The order in which keys turn
/// new is no longer the document's; nothing relied on it, a key occurs once in
/// the snapshot. The local-write race keeps its shape and gets shorter over the
/// whole refresh, though not for every key: the first ones now share the store
/// with fifteen others.
///
/// THE CALLER IS COVERED this time, which is the lesson `LI §9` paid for:
/// the loop is `refresh_in_place`, which this function calls and the unit
/// gates call too, and `tests/doc_index_refresh.rs` runs the whole of this
/// through `Store::load`. The rate in `local_net` was measured for this loop
/// while it still read one blob after the other (root `LN §14.4`): 20 chain
/// runs at the root's `5fddbbe` went 20 green, F4's 422 in 0 of 20 (3 and 4
/// of 20 at the two states before) and reader-side deletions after the
/// restart in 7 of 20 runs (11 of 16 before); with the F1 and F5 fixes on
/// top, the acceptance series went 29 of 29 green, F4 in 0 of 29. Those
/// numbers say nothing about reads at once: that form answers to a series of
/// its own over the same chain (`SRA` §8). On 2026-12-25, with up to 16 blobs
/// at once, 20 of 20 runs of `the_local_net_carries_gates_0_to_16` went green,
/// 135 to 195 s each. Another number of blobs still needs a series of its own.
///
/// An [`IMG_PREFIX`] entry is raw image bytes, not a document: it is left
/// out of the snapshot, so it never enters the RAM index and never reaches
/// a JSON decode (`NZ` B6, N4).
async fn refresh_doc_index(
    docs: &WillowDocs,
    doc: &Doc,
    client: &Arc<IrohClient>,
    index: &Arc<DocumentStoreIndex>,
) -> Result<usize> {
    let entries = docs
        .get_many(doc, Query::single_latest_per_key().build())
        .await?;

    // Left out of the snapshot, an `img/` key that stood in the index anyway
    // is pruned by the same pass that prunes a deleted one.
    let snapshot = entries
        .iter()
        .filter(|entry| !entry.key().starts_with(IMG_PREFIX.as_bytes()))
        .map(|entry| {
            let key = String::from_utf8_lossy(entry.key()).to_string();
            let hash = (entry.content_len() > 0).then(|| entry.content_hash().to_hex());
            (key, hash)
        })
        .collect();
    let count = refresh_in_place(index, snapshot, |hash: String| async move {
        client.cat_bytes(&hash).await
    })
    .await;

    debug!(
        "DocumentStore index synchronized from iroh-docs: {} keys read",
        count
    );
    Ok(count)
}

/// The body of [`refresh_doc_index`] after the `get_many`: `snapshot` is
/// its entries as `(key, Some(content hash))`, or `None` for a deletion
/// marker, and `fetch` is `cat_bytes`.
///
/// SPLIT FROM ITS SOURCE for the reason `rebuild_from` was — so a gate can
/// hold it mid-flight — with the one difference `LI §9` asked for: this is
/// the loop production runs, not a block beside it.
async fn refresh_in_place<F, Fut>(
    index: &DocumentStoreIndex,
    snapshot: Vec<(String, Option<String>)>,
    fetch: F,
) -> usize
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>>>,
{
    // Where `clear_all` sat: before the first `await`, so nothing written
    // locally during the loop below can be pruned by it.
    let live: HashSet<&str> = snapshot
        .iter()
        .filter(|(_, hash)| hash.is_some())
        .map(|(key, _)| key.as_str())
        .collect();
    index.retain_keys(&live);

    // Unordered: whichever fetch returns next is inserted next. Nothing here
    // waits on another blob, and nothing is collected first.
    let fetch = &fetch;
    let blobs = by_blob(
        snapshot
            .into_iter()
            .filter_map(|(key, hash)| Some((hash?, key))),
    );
    stream::iter(blobs)
        .map(|(hash, keys)| async move {
            let mut count = 0;
            let mut keys = keys.into_iter();
            while let Some(key) = keys.next() {
                match fetch(hash.clone()).await {
                    Ok(value) => {
                        // Read once is read for every key left, which ends the loop.
                        for sharing in keys.by_ref() {
                            index.insert(sharing, value.clone());
                            count += 1;
                        }
                        index.insert(key, value);
                        count += 1;
                    }
                    Err(e) => {
                        warn!(
                            "Failed to read content for key from iroh-docs, keeping its previous value: {:?}",
                            e
                        );
                    }
                }
            }
            count
        })
        .buffer_unordered(BLOB_READS_AT_ONCE)
        .fold(0, |sum, count| std::future::ready(sum + count))
        .await
}

/// The items of one refresh or scan under the blob they name, blobs in the
/// order of their first item and items in the order given.
///
/// This is how one call never reads a blob twice at once
/// ([`BLOB_READS_AT_ONCE`]): one future per blob takes its items one after the
/// other. A read that fails costs the item it was made for and the next one
/// asks again, as if each read alone; a read that succeeds answers all the items
/// left, since a hash has one content. No item waits for a read of another
/// future, so none holds one of the places while it waits.
fn by_blob<H, T>(items: impl Iterator<Item = (H, T)>) -> Vec<(H, Vec<T>)>
where
    H: Clone + Eq + std::hash::Hash,
{
    let mut places: HashMap<H, usize> = HashMap::new();
    let mut blobs: Vec<(H, Vec<T>)> = Vec::new();
    for (hash, item) in items {
        let place = *places.entry(hash.clone()).or_insert(blobs.len());
        if place == blobs.len() {
            blobs.push((hash, Vec::new()));
        }
        blobs[place].1.push(item);
    }
    blobs
}

/// Build the next map from `keys` and install it in ONE write.
///
/// SPLIT FROM ITS SOURCE so a test can hold it mid-flight: `LI T2` passes
/// a fetch that blocks on a channel after the first entry and reads the
/// index while the rebuild stands still there. NOTHING IN PRODUCTION
/// CALLS THIS — see the note below the doc block — and whoever wires it
/// up again inherits `T2` with it, which is a decision, then, and not an
/// accident.
///
/// The map is built OUTSIDE the lock and installed with `replace_all`.
//
// NO PRODUCTION CALLER any more, and it stays anyway. `refresh_doc_index`
// above went back to clear-and-refill because the swap measured worse, so
// the paragraph above describes the path `LI` built and the measurement
// then took away — read it as the starting point of a second attempt, not
// as a description of what this tree runs.
//
// `L7`: "went back to clear-and-refill" held until `LN` Task 25 (8). The
// second attempt did not start from here: it refreshes in place
// (`refresh_in_place`), because this block delays every key to the end,
// which is the half of the swap that measured worse.
//
// IT STAYS because it is the building block `LI T2` stands on: that gate
// can hold a rebuild mid-flight only because the fetch is a parameter
// here. Delete this and `T2` goes with it, and whoever next tries to
// close the empty window starts from zero instead of from a block that
// already has a test around it.
#[allow(dead_code)]
async fn rebuild_from<F, Fut>(
    index: &Arc<DocumentStoreIndex>,
    keys: Vec<(String, String)>,
    fetch: F,
) -> usize
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>>>,
{
    let mut next = HashMap::with_capacity(keys.len());
    let mut count = 0;
    for (key, hash) in keys {
        match fetch(hash).await {
            Ok(value) => {
                next.insert(key, value);
                count += 1;
            }
            Err(e) => {
                warn!("Failed to read content for key from iroh-docs: {:?}", e);
            }
        }
    }
    index.replace_all(next);
    count
}

impl StoreIndex for DocumentStoreIndex {
    type Error = GuardianError;

    fn contains_key(&self, key: &str) -> std::result::Result<bool, Self::Error> {
        let guard = self.index.read();
        Ok(guard.contains_key(key))
    }

    fn get_bytes(&self, key: &str) -> std::result::Result<Option<Vec<u8>>, Self::Error> {
        let guard = self.index.read();
        Ok(guard.get(key).cloned())
    }

    fn keys(&self) -> std::result::Result<Vec<String>, Self::Error> {
        let guard = self.index.read();
        Ok(guard.keys().cloned().collect())
    }

    fn len(&self) -> std::result::Result<usize, Self::Error> {
        let guard = self.index.read();
        Ok(guard.len())
    }

    fn is_empty(&self) -> std::result::Result<bool, Self::Error> {
        let guard = self.index.read();
        Ok(guard.is_empty())
    }

    /// No-op for the iroh-docs-based implementation.
    /// The local index is updated directly after each put/delete operation.
    fn update_index(
        &mut self,
        _log: &crate::log::Log,
        _entries: &[crate::log::entry::Entry],
    ) -> std::result::Result<(), Self::Error> {
        Ok(())
    }

    fn clear(&mut self) -> std::result::Result<(), Self::Error> {
        let mut guard = self.index.write();
        guard.clear();
        Ok(())
    }
}

/// DocumentStore implementation for GuardianDB using iroh-docs (WillowDocs).
///
/// This implementation uses the iroh-docs protocol for distributed document
/// storage with Last-Write-Wins (LWW) conflict resolution, replacing the
/// previous architecture based on BaseStore + OpLog.
///
/// # Architecture
///
/// - **Backend**: iroh-docs (Willow range-based reconciliation)
/// - **Write**: `doc.set_bytes()` / `doc.del()` via WillowDocs
/// - **Read**: Local in-memory index mirroring the iroh-docs state
/// - **Sync**: Automatic via Willow (no manual gossip heads)
/// - **Local index**: In-memory HashMap mirroring the iroh-docs state
pub struct GuardianDBDocumentStore {
    /// WillowDocs backend (iroh-docs) — replaces BaseStore.
    docs: WillowDocs,
    /// iroh-docs document handle for this namespace.
    doc_handle: Doc,
    /// AuthorId for write operations (mapped from the Identity).
    author_id: AuthorId,
    /// Access controller for permission validation.
    access_controller: Arc<dyn AccessController>,
    /// Event bus for reactive notifications.
    event_bus: Arc<EventBus>,
    /// Reference to the IrohClient (Store trait compatibility).
    client: Arc<IrohClient>,
    /// Cryptographic identity of the store.
    identity: Arc<Identity>,
    /// Store address (cached to resolve lifetime issues).
    cached_address: Arc<dyn Address + Send + Sync>,
    /// Database name.
    db_name: String,
    /// Local cache (sled) — used to persist the NamespaceId across reloads.
    cache: Arc<dyn Datastore>,
    /// Local in-memory index mirroring the iroh-docs state.
    index: Arc<DocumentStoreIndex>,
    /// Document options (marshal, unmarshal, key_extractor).
    doc_opts: CreateDocumentDBOptions,
    /// Span for structured tracing.
    span: Span,
    /// Tracer for telemetry.
    tracer: Arc<TracerWrapper>,
    /// Event emission interface (Store trait compatibility).
    emitter_interface: Arc<dyn crate::events::EmitterInterface + Send + Sync>,
    /// Empty log for compatibility with the Store trait (op_log()).
    empty_log: Arc<RwLock<crate::log::Log>>,
    /// Optional: BlobStore for large binary attachments.
    #[allow(dead_code)]
    blob_store: Option<Arc<crate::p2p::network::core::blobs::BlobStore>>,
    /// Whether this replica may originate writes. `false` when opened read-only (via the
    /// `read_only` option) or imported from a read-only `DocTicket` (no namespace secret).
    writable: bool,
    /// Transforms marshalled document bytes on the way to and from iroh-docs. Defaults to
    /// the no-op `IdentityCodec`. Applied *after* `doc_opts.marshal` and *before*
    /// `unmarshal`, so the codec sees serialized documents and the index mirrors the
    /// **stored** form. See [`crate::stores::payload_codec`].
    payload_codec: SharedPayloadCodec,
    /// The live index task; `close` ends it — noosphere `KB` §6.4.
    live: LiveTask,
}

#[async_trait::async_trait]
impl Store for GuardianDBDocumentStore {
    type Error = GuardianError;

    #[allow(deprecated)]
    fn events(&self) -> &dyn crate::events::EmitterInterface {
        self.emitter_interface.as_ref()
    }

    async fn close(&self) -> std::result::Result<(), Self::Error> {
        debug!("Starting DocumentStore close operation (iroh-docs backend)");
        self.live.stop().await;
        if let Err(e) = self.docs.close_doc(&self.doc_handle).await {
            warn!("Failed to close iroh-docs document: {:?}", e);
        }
        debug!("DocumentStore close completed");
        Ok(())
    }

    fn address(&self) -> &dyn Address {
        self.cached_address.as_ref()
    }

    fn index(&self) -> Box<dyn crate::traits::StoreIndex<Error = GuardianError> + Send + Sync> {
        Box::new(DocumentStoreIndex {
            index: self.index.index.clone(),
        })
    }

    fn store_type(&self) -> &str {
        "document"
    }

    fn cache(&self) -> Arc<dyn Datastore> {
        self.cache.clone()
    }

    async fn drop(&self) -> std::result::Result<(), Self::Error> {
        debug!("Starting DocumentStore drop operation (iroh-docs backend)");
        self.index.clear_all();
        let namespace_id = self.doc_handle.id();
        if let Err(e) = self.docs.drop_doc(namespace_id).await {
            warn!("Failed to drop iroh-docs document: {:?}", e);
        }
        if let Err(e) = self.cache.delete(NAMESPACE_CACHE_KEY).await {
            warn!("Failed to remove namespace from cache: {:?}", e);
        }
        debug!("DocumentStore drop completed");
        Ok(())
    }

    /// No-op for iroh-docs — Willow sync handles loading automatically.
    async fn load(&self, _amount: usize) -> std::result::Result<(), Self::Error> {
        self.sync_index_from_docs().await?;
        Ok(())
    }

    /// No-op for iroh-docs — Willow sync replaces the gossip heads exchange.
    async fn sync(
        &self,
        _heads: Vec<crate::log::entry::Entry>,
    ) -> std::result::Result<(), Self::Error> {
        self.sync_index_from_docs().await?;
        Ok(())
    }

    /// No-op for iroh-docs.
    async fn load_more_from(&self, _amount: u64, _entries: Vec<crate::log::entry::Entry>) {
        // iroh-docs manages its own incremental loading.
    }

    /// No-op for iroh-docs.
    async fn load_from_snapshot(&self) -> std::result::Result<(), Self::Error> {
        self.sync_index_from_docs().await?;
        Ok(())
    }

    /// Returns an empty Log for compatibility with the Store trait.
    /// In the iroh-docs architecture, the OpLog is no longer used.
    fn op_log(&self) -> Arc<parking_lot::RwLock<crate::log::Log>> {
        self.empty_log.clone()
    }

    fn client(&self) -> Arc<IrohClient> {
        self.client.clone()
    }

    fn db_name(&self) -> &str {
        &self.db_name
    }

    fn identity(&self) -> &Identity {
        &self.identity
    }

    fn access_controller(&self) -> &dyn crate::access_control::traits::AccessController {
        self.access_controller.as_ref()
    }

    /// Translates an Operation into iroh-docs operations (set_bytes/del).
    /// Returns a synthetic Entry for compatibility with the Store trait.
    async fn add_operation(
        &self,
        op: Operation,
        _on_progress_callback: Option<tokio::sync::mpsc::Sender<crate::log::entry::Entry>>,
    ) -> std::result::Result<crate::log::entry::Entry, Self::Error> {
        // Canonical write path for the public DocumentStore API: enforce read-only here too.
        self.ensure_writable()?;

        let key = op.key().cloned().unwrap_or_default();

        match op.op() {
            "PUT" => {
                // The operation carries marshalled document bytes, so it goes through the
                // codec exactly like the other write paths.
                let stored = self.encode_value(&key, op.value().to_vec())?;
                self.docs
                    .set_bytes(
                        &self.doc_handle,
                        self.author_id,
                        Bytes::from(key.clone().into_bytes()),
                        Bytes::from(stored.clone()),
                    )
                    .await?;
                self.index.insert(key, stored);
            }
            "DEL" => {
                self.docs
                    .del(
                        &self.doc_handle,
                        self.author_id,
                        Bytes::from(key.clone().into_bytes()),
                    )
                    .await?;
                self.index.remove(&key);
            }
            other => {
                return Err(GuardianError::Store(format!(
                    "Unknown operation: {}",
                    other
                )));
            }
        }

        // Create a synthetic Entry for compatibility.
        let payload = crate::guardian::serializer::serialize(&op).unwrap_or_default();
        let clock = LamportClock::new(self.identity.pub_key());
        let entry_arc = crate::log::entry::Entry::create(
            &self.client,
            (*self.identity).clone(),
            "",
            &payload,
            &[],
            Some(clock),
        );
        let entry = (*entry_arc).clone();
        Ok(entry)
    }

    fn span(&self) -> Arc<tracing::Span> {
        Arc::new(self.span.clone())
    }

    fn tracer(&self) -> Arc<TracerWrapper> {
        self.tracer.clone()
    }

    fn event_bus(&self) -> Arc<EventBus> {
        self.event_bus.clone()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl GuardianDBDocumentStore {
    /// Returns a reference to the tracing span used for instrumentation.
    pub fn span(&self) -> &Span {
        &self.span
    }

    /// Returns the NamespaceId of the underlying iroh-docs document.
    pub fn namespace_id(&self) -> iroh_docs::NamespaceId {
        self.doc_handle.id()
    }

    /// Generates a `DocTicket` (with write capability) for this store's iroh-docs namespace.
    /// The peer that receives the ticket can import the same namespace and replicate securely.
    ///
    /// Note: this grants write capability (carries the namespace secret). For role-gated
    /// sharing, the automatic ticket exchange hands out read or write tickets per requester
    /// (see [`GuardianDBDocumentStore::share_tickets`]).
    pub async fn share_ticket(&self) -> Result<String> {
        let ticket = self.docs.share_doc(&self.doc_handle, true).await?;
        Ok(ticket.to_string())
    }

    /// Generates both the read-only and read-write `DocTicket`s for this store's namespace.
    ///
    /// Returns `(read_ticket, write_ticket)`. The read ticket carries only the namespace
    /// public key (no write secret); the write ticket carries the namespace secret.
    pub async fn share_tickets(&self) -> Result<(String, String)> {
        let read_ticket = self.docs.share_doc(&self.doc_handle, false).await?;
        let write_ticket = self.docs.share_doc(&self.doc_handle, true).await?;
        Ok((read_ticket.to_string(), write_ticket.to_string()))
    }

    /// Returns whether this replica may originate writes.
    pub fn is_writable(&self) -> bool {
        self.writable
    }

    /// Fails fast if this replica is read-only, so callers get a clear error instead of
    /// producing entries that remote peers would silently reject.
    fn ensure_writable(&self) -> Result<()> {
        if self.writable {
            Ok(())
        } else {
            Err(GuardianError::Store(
                "store is read-only: this replica cannot originate writes".to_string(),
            ))
        }
    }

    /// Persists the replica's writability flag (best-effort).
    async fn persist_writable(cache: &dyn Datastore, writable: bool) {
        if let Err(e) = cache.put(WRITABLE_CACHE_KEY, &[writable as u8]).await {
            warn!("Failed to persist writability flag: {:?}", e);
        }
    }

    /// Loads the replica's writability flag, defaulting to `true` for legacy stores that
    /// predate the flag (they were always write-capable).
    async fn load_writable(cache: &dyn Datastore) -> bool {
        match cache.get(WRITABLE_CACHE_KEY).await {
            Ok(Some(bytes)) if !bytes.is_empty() => bytes[0] != 0,
            _ => true,
        }
    }

    /// Returns the AuthorId used for write operations.
    pub fn author_id(&self) -> AuthorId {
        self.author_id
    }

    /// Synchronizes the local index with the current state of the iroh-docs document.
    ///
    /// Queries the latest entry of every key and refreshes the in-memory
    /// index in place (`refresh_doc_index`): keys the document no longer
    /// holds are pruned, every other key is read again, and a key whose
    /// content cannot be read keeps its previous value.
    pub async fn sync_index_from_docs(&self) -> Result<usize> {
        refresh_doc_index(&self.docs, &self.doc_handle, &self.client, &self.index).await
    }

    /// Starts a background task that keeps the in-memory index synchronized with the
    /// iroh-docs namespace as REMOTE documents arrive via Willow sync.
    fn spawn_live_index_sync(&self) {
        let docs = self.docs.clone();
        let doc = self.doc_handle.clone();
        let client = self.client.clone();
        let index = self.index.clone();

        self.live.start(async move {
            let stream = match doc.subscribe().await {
                Ok(s) => s,
                Err(e) => {
                    warn!(
                        "Failed to subscribe to iroh-docs doc events (Document): {:?}",
                        e
                    );
                    return;
                }
            };

            use iroh_docs::engine::LiveEvent;
            let own = client.node_id();
            // The stream is drained beside the refresh, never behind it, and
            // a burst folds into one refresh (`stores/live_refresh.rs`: the
            // loop that awaited the refresh here deadlocked the docs actor).
            let wants_refresh = move |event: &std::result::Result<LiveEvent, _>| {
                // Rebuild the index ONLY on REMOTE-origin events (peer sync).
                // Local writes update the index directly (`put_impl`), so
                // rebuilding on them would be pure waste. An `InsertRemote` from
                // THIS node is a `put_at` of this store (`SR` §3.2), already in
                // the index — rebuilding on it would cost a full refresh per
                // copied row, O(N²) over a `rotate`.
                //
                // THIS DOES NOT AVOID THE RACE WITH A LOCAL WRITE, and the
                // line here used to claim it did. A remote event can arrive
                // between a local write and the read that follows it, and the
                // rebuild then overwrites the local key with whatever the
                // document holds. Closing that needs a generation counter at
                // `put_impl`/`del` or a rebuild lock; both were on the table
                // for `LI` and both were declined as a second, separate
                // decision (`LI §0.5`, `§7`).
                match event {
                    // `SR` §3.2: our own stamped writes come back as remote inserts.
                    Ok(LiveEvent::InsertRemote { from, .. }) => *from != own,
                    Ok(LiveEvent::ContentReady { .. })
                    | Ok(LiveEvent::PendingContentReady)
                    | Ok(LiveEvent::SyncFinished(_)) => true,
                    _ => false,
                }
            };
            let refresh = move || {
                let (docs, doc, client, index) =
                    (docs.clone(), doc.clone(), client.clone(), index.clone());
                async move {
                    if let Err(e) = refresh_doc_index(&docs, &doc, &client, &index).await {
                        warn!("Failed to update Document index via live sync: {:?}", e);
                    }
                }
            };
            crate::stores::live_refresh::refresh_on_events(stream, wants_refresh, refresh).await;
            debug!("Live index sync terminated for Document store");
        });
    }

    #[instrument(level = "debug", skip(client, identity, options))]
    pub async fn new(
        client: Arc<IrohClient>,
        identity: Arc<Identity>,
        addr: Arc<dyn Address>,
        mut options: NewStoreOptions,
    ) -> Result<Self> {
        // 1. If store-specific options are not provided, use the default for
        //    documents with an "_id" key.
        if options.store_specific_opts.is_none() {
            let default_opts = default_store_opts_for_map("_id");
            options.store_specific_opts = Some(Box::new(default_opts));
        }

        // 2. Downcast the specific options to the expected type.
        let specific_opts_box = options.store_specific_opts.take().ok_or_else(|| {
            GuardianError::InvalidArgument("StoreSpecificOpts is required".to_string())
        })?;
        let doc_opts = *specific_opts_box
            .downcast::<CreateDocumentDBOptions>()
            .map_err(|_| {
                GuardianError::InvalidArgument(
                    "Invalid type provided for opts.StoreSpecificOpts".to_string(),
                )
            })?;

        // --- 3. Initialize iroh-docs ---

        if !client.has_docs_client().await {
            client.init_docs().await.map_err(|e| {
                GuardianError::Store(format!("Failed to initialize iroh-docs: {}", e))
            })?;
        }

        let mut docs = client.docs_client().await.ok_or_else(|| {
            GuardianError::Store("iroh-docs not available after initialization".to_string())
        })?;

        // --- 4. Get the AuthorId ---

        let author_id = docs.get_or_init_author().await.map_err(|e| {
            GuardianError::Store(format!("Failed to initialize iroh-docs author: {}", e))
        })?;

        // --- 5. Configure the components ---

        let db_name = addr.get_path().to_string();
        let span = tracing::info_span!("document_store", address = %addr.to_string());

        let event_bus = Arc::new(options.event_bus.unwrap_or_default());

        let access_controller = options.access_controller.unwrap_or_else(|| {
            let mut default_access = HashMap::new();
            default_access.insert("write".to_string(), vec!["*".to_string()]);
            Arc::new(SimpleAccessController::new(Some(default_access))) as Arc<dyn AccessController>
        });
        // Clone to register the ticket provider (gate for who can replicate).
        let access_controller_for_registry = access_controller.clone();
        // Ticket exchange key = the store NAME (last segment of the address), consistent
        // across nodes (same as the gossip topic). Captured before `addr` is moved.
        let store_key = addr
            .to_string()
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_string();

        let tracer = options.tracer.unwrap_or_else(|| {
            Arc::new(TracerWrapper::Noop(
                NoopTracerProvider::new().tracer("berty.guardian-db"),
            ))
        });

        let cache: Arc<dyn Datastore> = if let Some(cache) = options.cache {
            cache
        } else {
            let cache_dir = if options.directory.is_empty() {
                format!("./GuardianDB/{}/cache", addr)
            } else {
                format!("{}/cache", options.directory)
            };
            Self::create_cache(addr.as_ref(), &cache_dir)?
        };

        let emitter_interface: Arc<dyn crate::events::EmitterInterface + Send + Sync> =
            Arc::new(EventEmitter::new());

        // --- 6. Create, open or import the iroh-docs document ---

        // A node opened read-only must never create a namespace (it would mint its own write
        // secret and become an isolated writer). It may only import an existing one.
        let requested_read_only = options.read_only.unwrap_or(false);

        // Resolve the DocTicket: explicit (options) takes priority; otherwise try AUTOMATIC EXCHANGE
        // with known peers (joining the shared namespace of an authorized peer).
        let resolved_ticket: Option<String> = match options.doc_ticket.clone() {
            Some(t) => Some(t),
            None => client.backend().resolve_shared_ticket(&store_key).await,
        };

        // Establish the document, tracking whether this replica holds the namespace write
        // secret (`doc_is_writable`). If a DocTicket was resolved, import the peer's SHARED
        // namespace (secure replication via capability). Otherwise, create/reopen locally.
        let (doc_handle, doc_is_writable) = if let Some(ticket_str) = resolved_ticket.as_ref() {
            let ticket = ticket_str
                .parse::<iroh_docs::DocTicket>()
                .map_err(|e| GuardianError::Store(format!("Invalid DocTicket: {}", e)))?;
            // The ticket's capability determines whether we receive the write secret.
            let ticket_writable = matches!(ticket.capability, Capability::Write(_));
            let doc = docs.import_doc(ticket).await?;
            let ns_id = doc.id();
            cache
                .put(NAMESPACE_CACHE_KEY, ns_id.as_bytes())
                .await
                .map_err(|e| {
                    GuardianError::Store(format!("Failed to persist imported NamespaceId: {}", e))
                })?;
            Self::persist_writable(cache.as_ref(), ticket_writable).await;
            info!(
                writable = ticket_writable,
                "Imported shared iroh-docs document via ticket: {:?}", ns_id
            );
            (doc, ticket_writable)
        } else {
            match cache.get(NAMESPACE_CACHE_KEY).await {
                Ok(Some(namespace_bytes)) if namespace_bytes.len() == 32 => {
                    let mut ns_bytes = [0u8; 32];
                    ns_bytes.copy_from_slice(&namespace_bytes);
                    let namespace_id = iroh_docs::NamespaceId::from(ns_bytes);

                    match docs.open_doc(namespace_id).await? {
                        Some(doc) => {
                            // Writability recorded when the namespace was established; legacy
                            // stores without the flag are assumed write-capable.
                            let writable = Self::load_writable(cache.as_ref()).await;
                            info!(
                                writable,
                                "Reopened existing iroh-docs document: {:?}", namespace_id
                            );
                            (doc, writable)
                        }
                        None if requested_read_only => {
                            return Err(GuardianError::Store(format!(
                                "Read-only store '{}' cannot create a namespace and the cached \
                                 namespace {:?} was not found; no ticket available to import",
                                store_key, namespace_id
                            )));
                        }
                        None => {
                            warn!(
                                "Cached namespace {:?} not found, creating new document",
                                namespace_id
                            );
                            let doc = docs.create_doc().await?;
                            let ns_id = doc.id();
                            cache
                                .put(NAMESPACE_CACHE_KEY, ns_id.as_bytes())
                                .await
                                .map_err(|e| {
                                    GuardianError::Store(format!(
                                        "Failed to persist NamespaceId: {}",
                                        e
                                    ))
                                })?;
                            Self::persist_writable(cache.as_ref(), true).await;
                            info!("Created new iroh-docs document: {:?}", ns_id);
                            (doc, true)
                        }
                    }
                }
                _ if requested_read_only => {
                    return Err(GuardianError::Store(format!(
                        "Read-only store '{}' cannot create a namespace and none was available \
                         to import (no ticket, no cached namespace)",
                        store_key
                    )));
                }
                _ => {
                    let doc = docs.create_doc().await?;
                    let ns_id = doc.id();
                    cache
                        .put(NAMESPACE_CACHE_KEY, ns_id.as_bytes())
                        .await
                        .map_err(|e| {
                            GuardianError::Store(format!("Failed to persist NamespaceId: {}", e))
                        })?;
                    Self::persist_writable(cache.as_ref(), true).await;
                    info!("Created new iroh-docs document: {:?}", ns_id);
                    (doc, true)
                }
            }
        };

        // Effective writability: a node explicitly opened read-only never writes, even if it
        // happens to hold a write-capable namespace (defense in depth).
        let writable = doc_is_writable && !requested_read_only;

        // --- 7. Create an empty Log for compatibility with the Store trait ---

        let empty_log = {
            use crate::log::{AdHocAccess, Log, LogOptions};
            let log_opts = LogOptions {
                id: Some(&db_name),
                access: AdHocAccess,
                entries: &[],
                heads: &[],
                clock: None,
                sort_fn: None,
            };
            Arc::new(RwLock::new(Log::new(
                client.clone(),
                (*identity).clone(),
                log_opts,
            )))
        };

        // --- 8. Initialize the BlobStore (optional, for large attachments) ---

        let blob_store = client.blobs_client().await.map(Arc::new);

        // --- 9. Create the instance and synchronize the index ---

        let index = Arc::new(DocumentStoreIndex::new());
        // Address trait already requires Send + Sync, so this coercion is safe
        let cached_address: Arc<dyn Address + Send + Sync> = addr as Arc<dyn Address + Send + Sync>;

        let store = GuardianDBDocumentStore {
            docs,
            doc_handle,
            author_id,
            access_controller,
            event_bus,
            client,
            identity,
            cached_address,
            db_name,
            cache,
            index,
            doc_opts,
            span,
            tracer,
            emitter_interface,
            empty_log,
            blob_store,
            writable,
            payload_codec: codec_or_identity(options.payload_codec),
            live: LiveTask::default(),
        };

        // Synchronize the local index with the iroh-docs document state.
        match store.sync_index_from_docs().await {
            Ok(count) => {
                if count > 0 {
                    info!(
                        "DocumentStore initialized with {} entries from iroh-docs",
                        count
                    );
                }
            }
            Err(e) => {
                warn!(
                    "Failed to sync index on initialization: {:?}. Store will start empty.",
                    e
                );
            }
        }

        // Start the reactive live sync: keeps the index updated as remote documents
        // arrive via Willow sync (essential for P2P replication to reflect in get()/query()).
        store.spawn_live_index_sync();

        // Register this store as a DocTicket provider for authorized peers (automatic exchange).
        // The capability is gated per requester by the AccessController: write-authorized peers
        // get the write ticket (namespace secret), read-only peers get the read ticket.
        //
        // A replica imported with a read ticket holds no namespace write secret, and iroh-docs
        // refuses to mint the write ticket for it, so it is not a provider (noosphere KB §12
        // "Nur-Lese-Kopie ohne Share-Ticket", test
        // `a_read_only_import_does_not_try_to_mint_a_write_ticket`).
        if doc_is_writable {
            match store.share_tickets().await {
                Ok((read_ticket, write_ticket)) => {
                    store
                        .client
                        .backend()
                        .register_ticket_provider(
                            store_key,
                            read_ticket,
                            write_ticket,
                            access_controller_for_registry,
                        )
                        .await;
                }
                Err(e) => {
                    warn!(
                        "Failed to generate share tickets, store not registered for exchange: {:?}",
                        e
                    );
                }
            }
        } else {
            debug!("read-only replica: not registered as ticket provider");
        }

        info!(
            "GuardianDBDocumentStore initialized with iroh-docs backend (namespace={:?}, author={:?})",
            store.doc_handle.id(),
            store.author_id
        );

        Ok(store)
    }

    /// Returns the raw, still-encoded bytes held in the index for `key`.
    ///
    /// Test-only: lets the suite assert what actually reaches storage, which is the
    /// whole point of a payload codec and is otherwise invisible through the API.
    #[cfg(test)]
    pub(crate) fn stored_value_for_test(&self, key: &str) -> Option<Vec<u8>> {
        self.index.get_value(key)
    }

    /// Injects already-encoded bytes straight into the index, bypassing the codec.
    ///
    /// Test-only: reproduces a record replicated from a peer whose key material this
    /// node does not have, which is otherwise only reachable by standing up two
    /// synchronizing nodes.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn put_raw_for_test(&self, key: &str, stored: Vec<u8>) {
        self.index.insert(key.to_string(), stored);
    }

    /// Encodes marshalled document bytes into the form stored in iroh-docs.
    fn encode_value(&self, key: &str, marshalled: Vec<u8>) -> Result<Vec<u8>> {
        let address = self.cached_address.to_string();
        let ctx = RecordCtx::new(&address, key);
        self.payload_codec.encode(&ctx, &marshalled)
    }

    /// Recovers marshalled document bytes from the stored form.
    fn decode_value(&self, key: &str, stored: Vec<u8>) -> Result<Vec<u8>> {
        let address = self.cached_address.to_string();
        let ctx = RecordCtx::new(&address, key);
        self.payload_codec.decode(&ctx, &stored)
    }

    /// Reads a record from the index and decodes it, yielding `None` both when the key is
    /// absent and when this replica cannot decode the value (a namespace may legitimately
    /// hold records encoded with key material this node does not have).
    fn indexed_value(&self, key: &str) -> Option<Vec<u8>> {
        let stored = self.index.get_value(key)?;
        match self.decode_value(key, stored) {
            Ok(plaintext) => Some(plaintext),
            Err(_) => {
                warn!(
                    codec = self.payload_codec.codec_id(),
                    key, "Skipping record that could not be decoded with the configured codec"
                );
                None
            }
        }
    }

    #[instrument(level = "debug", skip(self, opts))]
    pub async fn get(
        &self,
        key: &str,
        opts: Option<DocumentStoreGetOptions>,
    ) -> Result<Vec<Document>> {
        let _entered = self.span.enter();
        let opts = opts.unwrap_or_default();

        let has_multiple_terms = key.contains(' ');
        let mut key_for_search = key.to_string();

        if has_multiple_terms {
            key_for_search = key_for_search.replace('.', " ");
        }
        if opts.case_insensitive {
            key_for_search = key_for_search.to_lowercase();
        }

        let mut documents: Vec<Document> = Vec::new();

        for index_key in self.index.keys() {
            let mut index_key_for_search = index_key.clone();

            if opts.case_insensitive {
                index_key_for_search = index_key_for_search.to_lowercase();
                if has_multiple_terms {
                    index_key_for_search = index_key_for_search.replace('.', " ");
                }
            }

            let matches = if opts.partial_matches {
                index_key_for_search.contains(&key_for_search)
            } else {
                index_key_for_search == key_for_search
            };

            if !matches {
                continue;
            }

            if let Some(value_bytes) = self.indexed_value(&index_key) {
                let doc: Document = serde_json::from_slice(&value_bytes).map_err(|e| {
                    GuardianError::Serialization(format!(
                        "Unable to deserialize the value for key {}: {}",
                        index_key, e
                    ))
                })?;
                documents.push(doc);
            }
        }

        Ok(documents)
    }

    #[instrument(level = "debug", skip(self, document))]
    pub async fn put(&mut self, document: Document) -> Result<Operation> {
        self.ensure_writable()?;
        let _entered = self.span.enter();

        let key = (self.doc_opts.key_extractor)(&document)?;
        let data = (self.doc_opts.marshal)(&document)?;
        let stored = self.encode_value(&key, data.clone())?;

        // Write directly to iroh-docs (Willow handles sync).
        self.docs
            .set_bytes(
                &self.doc_handle,
                self.author_id,
                Bytes::from(key.clone().into_bytes()),
                Bytes::from(stored.clone()),
            )
            .await
            .map_err(|e| {
                GuardianError::Store(format!("Error writing key '{}' to iroh-docs: {}", key, e))
            })?;

        // Update the local index immediately (stored form).
        self.index.insert(key.clone(), stored);

        debug!("PUT key='{}' ({} bytes) via iroh-docs", key, data.len());

        Ok(Operation::new(Some(key), "PUT".to_string(), Some(data)))
    }

    #[instrument(level = "debug", skip(self))]
    pub async fn delete(&mut self, document_id: &str) -> Result<Operation> {
        self.ensure_writable()?;
        let _entered = self.span.enter();

        // Check whether the entry exists in the local index.
        if self.index.get_value(document_id).is_none() {
            return Err(GuardianError::NotFound(format!(
                "No entry with key '{}' in the database",
                document_id
            )));
        }

        // Remove from iroh-docs (Willow handles sync).
        let deleted = self
            .docs
            .del(
                &self.doc_handle,
                self.author_id,
                Bytes::from(document_id.as_bytes().to_vec()),
            )
            .await
            .map_err(|e| {
                GuardianError::Store(format!(
                    "Error deleting key '{}' in iroh-docs: {}",
                    document_id, e
                ))
            })?;

        // Update the local index immediately.
        self.index.remove(document_id);

        debug!(
            "DEL key='{}' ({} entries removed) via iroh-docs",
            document_id, deleted
        );

        Ok(Operation::new(
            Some(document_id.to_string()),
            "DEL".to_string(),
            None,
        ))
    }

    /// `&self` variant of [`put`](Self::put), for callers holding a shared reference
    /// (e.g. the admin RPC over `Arc<dyn Store>`). The write path is interior-mutable
    /// (iroh-docs `set_bytes` + the index's own locking), so no `&mut self` is needed.
    #[instrument(level = "debug", skip(self, document))]
    pub async fn put_impl(&self, document: Document) -> Result<Operation> {
        self.ensure_writable()?;
        let key = (self.doc_opts.key_extractor)(&document)?;
        let data = (self.doc_opts.marshal)(&document)?;
        self.put_raw_at(&key, data.clone(), None).await?;
        Ok(Operation::new(Some(key), "PUT".to_string(), Some(data)))
    }

    /// Write `bytes` at `key` as they are (`DR` §6 N9): the store's payload
    /// codec ([`Self::encode_value`]) applied, nothing marshalled, no key read
    /// out of a document. `None` writes now and always answers
    /// [`Placed::Written`] — [`Self::put_impl`]'s write; `Some(t)` writes at
    /// `t` with [`Self::put_at`]'s rules. Both of those call this after their
    /// marshal, so the three are one write path.
    pub async fn put_raw_at(
        &self,
        key: &str,
        bytes: Vec<u8>,
        timestamp: Option<u64>,
    ) -> Result<Placed> {
        self.ensure_writable()?;
        let _entered = self.span.enter();
        let stored = self.encode_value(key, bytes)?;
        let key = key.to_string();
        let Some(timestamp) = timestamp else {
            self.docs
                .set_bytes(
                    &self.doc_handle,
                    self.author_id,
                    Bytes::from(key.clone().into_bytes()),
                    Bytes::from(stored.clone()),
                )
                .await
                .map_err(|e| {
                    GuardianError::Store(format!(
                        "Error writing key '{}' to iroh-docs: {}",
                        key, e
                    ))
                })?;
            self.index.insert(key, stored);
            return Ok(Placed::Written);
        };
        let own = *self.client.node_id().as_bytes();
        let placed = self
            .docs
            .set_bytes_at(
                &self.doc_handle,
                self.author_id,
                Bytes::from(key.clone().into_bytes()),
                Bytes::from(stored.clone()),
                timestamp,
                own,
            )
            .await
            .map_err(|e| {
                GuardianError::Store(format!("Error writing key '{}' to iroh-docs: {}", key, e))
            })?;
        if placed == Placed::Written {
            let latest = self
                .docs
                .get_many(
                    &self.doc_handle,
                    Query::single_latest_per_key().key_exact(key.as_bytes()),
                )
                .await?;
            if latest
                .first()
                .is_some_and(|e| e.author() == self.author_id && e.timestamp() == timestamp)
            {
                self.index.insert(key, stored);
            }
        }
        Ok(placed)
    }

    /// [`Self::put_impl`] at a STATED entry timestamp (`SR` §3.2).
    ///
    /// The index takes the value only when this entry is now the latest at its
    /// key: the copy writes rows OLDER than now, and another author's newer entry
    /// — a deletion marker the copy's absent-check cannot see — must keep winning
    /// in the index as it does in the document.
    ///
    /// The own-deletion-marker pre-check and its limits (D9), and the effect on
    /// this author's head in `latest_per_author` (may be lowered until the
    /// author's next ordinary write) and on delivery to joined peers (not
    /// gossiped, D10): see `WillowDocs::set_bytes_at`.
    pub async fn put_at(&self, document: Document, timestamp: u64) -> Result<Placed> {
        self.ensure_writable()?;
        let key = (self.doc_opts.key_extractor)(&document)?;
        let data = (self.doc_opts.marshal)(&document)?;
        self.put_raw_at(&key, data, Some(timestamp)).await
    }

    /// `&self` variant of [`delete`](Self::delete). See [`put_impl`](Self::put_impl).
    #[instrument(level = "debug", skip(self))]
    pub async fn delete_impl(&self, document_id: &str) -> Result<Operation> {
        self.ensure_writable()?;
        let _entered = self.span.enter();

        if self.index.get_value(document_id).is_none() {
            return Err(GuardianError::NotFound(format!(
                "No entry with key '{}' in the database",
                document_id
            )));
        }

        self.docs
            .del(
                &self.doc_handle,
                self.author_id,
                Bytes::from(document_id.as_bytes().to_vec()),
            )
            .await
            .map_err(|e| {
                GuardianError::Store(format!(
                    "Error deleting key '{}' in iroh-docs: {}",
                    document_id, e
                ))
            })?;

        self.index.remove(document_id);
        Ok(Operation::new(
            Some(document_id.to_string()),
            "DEL".to_string(),
            None,
        ))
    }

    #[instrument(level = "debug", skip(self, documents))]
    pub async fn put_batch(&mut self, documents: Vec<Document>) -> Result<Vec<Operation>> {
        self.ensure_writable()?;
        if documents.is_empty() {
            return Err(GuardianError::InvalidArgument(
                "Nothing to add to the store".to_string(),
            ));
        }

        let mut operations = Vec::new();

        for doc in documents {
            let op = self.put(doc).await?;
            operations.push(op);
        }

        Ok(operations)
    }

    #[instrument(level = "debug", skip(self, documents))]
    pub async fn put_all(&mut self, documents: Vec<Document>) -> Result<Operation> {
        self.ensure_writable()?;
        if documents.is_empty() {
            return Err(GuardianError::InvalidArgument(
                "Nothing to add to the store".to_string(),
            ));
        }

        let mut to_add: Vec<(String, Vec<u8>)> = Vec::new();

        for doc in documents {
            let key = (self.doc_opts.key_extractor)(&doc).map_err(|_| {
                GuardianError::InvalidArgument(
                    "One of the provided documents has no index key".to_string(),
                )
            })?;

            let data = (self.doc_opts.marshal)(&doc).map_err(|_| {
                GuardianError::Serialization(
                    "Could not serialize one of the provided documents".to_string(),
                )
            })?;

            to_add.push((key, data));
        }

        // Each document is an individual set_bytes (iroh-docs has no batch API).
        for (key, data) in &to_add {
            let stored = self.encode_value(key, data.clone())?;
            self.docs
                .set_bytes(
                    &self.doc_handle,
                    self.author_id,
                    Bytes::from(key.clone().into_bytes()),
                    Bytes::from(stored.clone()),
                )
                .await
                .map_err(|e| {
                    GuardianError::Store(format!("Error writing key '{}' to iroh-docs: {}", key, e))
                })?;

            // Update the local index immediately (stored form).
            self.index.insert(key.clone(), stored);
        }

        debug!("PUTALL {} documents via iroh-docs", to_add.len());

        // Return an Operation representing the batch.
        let first_key = to_add.first().map(|(k, _)| k.clone());
        Ok(Operation::new(first_key, "PUTALL".to_string(), None))
    }

    /// Every indexed document `filter` accepts. An `img/` key is skipped before
    /// any decode: its value is raw image bytes, not a document, so it never
    /// reaches the JSON decode (`NZ` B6, N4) — the refresh keeps such keys out
    /// of the index already, this holds for a local write as well.
    #[instrument(level = "debug", skip(self, filter))]
    pub fn query<F>(&self, mut filter: F) -> Result<Vec<Document>>
    where
        F: FnMut(&Document) -> Result<bool>,
    {
        let mut results: Vec<Document> = Vec::new();

        for index_key in self.index.keys() {
            if index_key.starts_with(IMG_PREFIX) {
                continue;
            }
            if let Some(doc_bytes) = self.indexed_value(&index_key) {
                let doc: Document = serde_json::from_slice(&doc_bytes).map_err(|e| {
                    GuardianError::Serialization(format!(
                        "Could not deserialize the document: {}",
                        e
                    ))
                })?;

                if filter(&doc)? {
                    results.push(doc);
                }
            }
        }

        Ok(results)
    }

    /// Every document under `prefix`, read from the iroh-docs document itself.
    ///
    /// The trait method of the same name, on the concrete store — see
    /// `crate::traits::DocumentStore::scan_docs` for what it is FOR. What is
    /// worth saying here is how it differs from its two neighbours:
    ///
    /// - against [`Self::query`]: it never looks at `self.index`, so a rebuild
    ///   running beside it cannot empty its answer;
    /// - against [`refresh_doc_index`]: an entry it cannot fetch or decode is an
    ///   ERROR and not a `warn!` that keeps whatever the index held for the key
    ///   (`L7`: "and a skip" until `LN` Task 25 (8)). For a cache a dropped
    ///   entry is a miss the next read repairs; for a lineage it is an invisible ancestor,
    ///   which is the same fork this whole path exists to prevent — only quieter.
    ///   Same line as `an_unreadable_peer_makes_list_fail_instead_of_shortening_it`.
    ///
    /// An entry with `content_len() == 0` is skipped all the same: that is a
    /// deletion marker and not an unreadable entry, and the two are not the same
    /// thing.
    pub async fn scan_docs(&self, prefix: &str) -> Result<Vec<Document>> {
        Ok(self
            .scan_entries(prefix, None)
            .await?
            .into_iter()
            .map(|(document, _)| document)
            .collect())
    }

    /// [`Self::scan_docs`] with each entry's timestamp (`SR` §3.2).
    pub async fn scan_docs_stamped(&self, prefix: &str) -> Result<Vec<(Document, u64)>> {
        self.scan_entries(prefix, None).await
    }

    /// [`Self::scan_docs_stamped`], but an entry whose content no local blob holds
    /// is SKIPPED and its key returned beside the documents (`SR` §3.3) — for
    /// `rotate --leave-missing` alone. A document that does not decode is still an
    /// error.
    pub async fn scan_docs_stamped_lossy(
        &self,
        prefix: &str,
    ) -> Result<(Vec<(Document, u64)>, Vec<String>)> {
        let mut missing = Vec::new();
        let found = self.scan_entries(prefix, Some(&mut missing)).await?;
        Ok((found, missing))
    }

    /// The trait method of the same name, on the concrete store: the newest entry
    /// at exactly `key` over all authors, empty ones included, and its timestamp.
    /// For the rotation's claim stamp — one microsecond above whatever stands at
    /// the claim key (`SR` D11, `SRN` N1) — which an entry without a local blob or
    /// a deletion marker must not hide. No `cat_bytes`: nothing here checks the
    /// content.
    pub async fn latest_stamp_at(&self, key: &str) -> Result<Option<u64>> {
        let _entered = self.span.enter();
        let entries = self
            .docs
            .get_many(
                &self.doc_handle,
                Query::single_latest_per_key()
                    .key_exact(key.as_bytes())
                    .include_empty()
                    .build(),
            )
            .await?;
        Ok(entries.iter().map(|e| e.timestamp()).max())
    }

    /// Every entry under `prefix` as [`RawEntry`] — `DR` §6 N9.
    pub async fn scan_raw(&self, prefix: &str) -> Result<Vec<RawEntry>> {
        self.scan_raw_entries(prefix, None).await
    }

    /// The trait method of the same name, on the concrete store: the keys of
    /// [`Self::scan_raw_entries`]' query, deletion markers left out, without a
    /// single `cat_bytes` — an entry whose blob is not local still lists its
    /// key (`DR` §8 S).
    pub async fn keys_under(&self, prefix: &str) -> Result<Vec<String>> {
        let _entered = self.span.enter();
        let entries = self
            .docs
            .get_many(
                &self.doc_handle,
                Query::single_latest_per_key().key_prefix(prefix).build(),
            )
            .await?;
        Ok(entries
            .iter()
            .filter(|entry| entry.content_len() > 0)
            .map(|entry| String::from_utf8_lossy(entry.key()).to_string())
            .collect())
    }

    /// [`Self::scan_raw`], skipping and naming an entry whose blob is not
    /// local.
    pub async fn scan_raw_lossy(&self, prefix: &str) -> Result<(Vec<RawEntry>, Vec<String>)> {
        let mut missing = Vec::new();
        let found = self.scan_raw_entries(prefix, Some(&mut missing)).await?;
        Ok((found, missing))
    }

    /// The body of [`Self::scan_docs`]: every document under `prefix` with the
    /// timestamp of the entry it was read from. With `missing`, an entry whose
    /// blob is not local is skipped and its key pushed there; without, it fails.
    async fn scan_entries(
        &self,
        prefix: &str,
        missing: Option<&mut Vec<String>>,
    ) -> Result<Vec<(Document, u64)>> {
        let raw = self.scan_raw_entries(prefix, missing).await?;
        let mut out = Vec::with_capacity(raw.len());
        for entry in raw {
            let document: Document = serde_json::from_slice(&entry.bytes).map_err(|e| {
                GuardianError::Serialization(format!(
                    "Could not deserialize the document under '{}': {}",
                    entry.key, e
                ))
            })?;
            out.push((document, entry.timestamp));
        }

        debug!("SCAN prefix='{}' → {} documents via iroh-docs", prefix, out.len());
        Ok(out)
    }

    /// The body of [`Self::scan_raw`] and of [`Self::scan_entries`]: every
    /// entry under `prefix`, its blob read and run through the payload codec,
    /// parsed by nobody (`DR` §6 N9). With `missing`, an entry whose blob is not
    /// local is skipped and its key pushed there; without, it fails.
    async fn scan_raw_entries(
        &self,
        prefix: &str,
        missing: Option<&mut Vec<String>>,
    ) -> Result<Vec<RawEntry>> {
        let _entered = self.span.enter();

        // `key_prefix` on the SingleLatestPerKey builder and not the other way
        // round: `Query::key_prefix` yields a `QueryBuilder<FlatQuery>`, which has
        // no `single_latest_per_key`. The vendor's own note says the key filter is
        // applied BEFORE the grouping, which is the order this read wants.
        let entries = self
            .docs
            .get_many(
                &self.doc_handle,
                Query::single_latest_per_key().key_prefix(prefix).build(),
            )
            .await?;

        let held = entries
            .iter()
            .filter(|entry| entry.content_len() > 0)
            .map(|entry| {
                let key = String::from_utf8_lossy(entry.key()).to_string();
                (key, entry.content_hash(), entry.timestamp())
            })
            .collect();
        let found = scan_blobs(
            held,
            |&hash| async move { self.client.cat_bytes(&hash.to_hex()).await },
            |&hash| self.blob_is_local(hash),
            |key, stored| self.decode_value(key, stored),
            missing,
        )
        .await?;

        Ok(found
            .into_iter()
            .map(|(key, timestamp, bytes)| RawEntry {
                key,
                bytes,
                timestamp,
            })
            .collect())
    }

    /// Whether the local blob store holds `hash` completely (the predicate of
    /// `Node::missing_blobs`).
    async fn blob_is_local(&self, hash: iroh_blobs::Hash) -> Result<bool> {
        let store = self.client.backend().get_store_for_blobs().await?;
        let store = store.read().await;
        store
            .blobs()
            .has(hash)
            .await
            .map_err(|e| GuardianError::Other(format!("blob store: {e}")))
    }

    pub fn store_type(&self) -> &'static str {
        "document"
    }

    /// Creates a sled-based cache to persist the NamespaceId.
    fn create_cache(address: &dyn Address, cache_dir: &str) -> Result<Arc<dyn Datastore>> {
        use crate::cache::level_down::LevelDownCache;
        use crate::cache::{Cache, CacheMode, Options};

        let cache_options = Options {
            span: None,
            max_cache_size: Some(100 * 1024 * 1024),
            cache_mode: CacheMode::Auto,
        };

        let cache_manager = LevelDownCache::new(Some(&cache_options));
        let address_string = address.to_string();
        let parsed_address = crate::address::parse(&address_string)
            .map_err(|e| GuardianError::Store(format!("Failed to parse address: {}", e)))?;

        let boxed_datastore = cache_manager
            .load(cache_dir, &parsed_address)
            .map_err(|e| GuardianError::Store(format!("Failed to create cache: {}", e)))?;

        struct DatastoreWrapper {
            inner: Box<dyn Datastore + Send + Sync>,
        }

        #[async_trait::async_trait]
        impl Datastore for DatastoreWrapper {
            async fn get(&self, key: &[u8]) -> crate::guardian::error::Result<Option<Vec<u8>>> {
                self.inner.get(key).await
            }
            async fn put(&self, key: &[u8], value: &[u8]) -> crate::guardian::error::Result<()> {
                self.inner.put(key, value).await
            }
            async fn has(&self, key: &[u8]) -> crate::guardian::error::Result<bool> {
                self.inner.has(key).await
            }
            async fn delete(&self, key: &[u8]) -> crate::guardian::error::Result<()> {
                self.inner.delete(key).await
            }
            async fn query(
                &self,
                query: &crate::data_store::Query,
            ) -> crate::guardian::error::Result<crate::data_store::Results> {
                self.inner.query(query).await
            }
            async fn list_keys(
                &self,
                prefix: &[u8],
            ) -> crate::guardian::error::Result<Vec<crate::data_store::Key>> {
                self.inner.list_keys(prefix).await
            }
            fn as_any(&self) -> &dyn std::any::Any {
                self
            }
        }

        Ok(Arc::new(DatastoreWrapper {
            inner: boxed_datastore,
        }))
    }
}

/// Returns a closure that extracts a field from a `serde_json::Value::Object`.
///
/// The returned closure captures the `key_field` for later use.
pub fn map_key_extractor(key_field: String) -> impl Fn(&Document) -> Result<String> {
    move |doc: &Document| {
        // Ensure the document is a JSON object (map).
        let obj = doc.as_object().ok_or_else(|| {
            GuardianError::InvalidArgument(
                "The entry must be a JSON object (map[string]interface{{}})".to_string(),
            )
        })?;

        // Look up the key field in the object.
        let value = obj.get(&key_field).ok_or_else(|| {
            GuardianError::NotFound(format!(
                "Missing value for field `{}` in the entry",
                key_field
            ))
        })?;

        // Ensure the found value is a string.
        let key = value.as_str().ok_or_else(|| {
            GuardianError::InvalidArgument(format!(
                "The value for field `{}` is not a string",
                key_field
            ))
        })?;

        // Validate that the key is not empty.
        if key.is_empty() {
            return Err(GuardianError::InvalidArgument(format!(
                "The field `{}` cannot be an empty string",
                key_field
            )));
        }

        Ok(key.to_string())
    }
}

/// Creates a default set of options for a store that handles map-based documents
/// (JSON Objects), using a specific field as the key.
pub fn default_store_opts_for_map(key_field: &str) -> CreateDocumentDBOptions {
    CreateDocumentDBOptions {
        marshal: Arc::new(|doc: &Document| serde_json::to_vec(doc).map_err(GuardianError::from)),
        unmarshal: Arc::new(|bytes: &[u8]| {
            serde_json::from_slice(bytes).map_err(GuardianError::from)
        }),
        // Use the higher-order function to create the key-extractor closure.
        key_extractor: Arc::new(map_key_extractor(key_field.to_string())),

        item_factory: Arc::new(|| Value::Object(Map::new())),
    }
}

/// One entry's blob for `GuardianDBDocumentStore::scan_raw_entries`:
/// `Some(bytes)`, or `None` for a key the lossy scan steps over (pushed onto
/// `missing`). `read` and `is_local` are the store's `cat_bytes` and
/// `blob_is_local`, passed in so the decision can be held without a node.
///
/// `SR` §3.3: only the lossy scan steps over a missing blob. `SR` E13: only a
/// blob the store does not hold (or holds incompletely) is missing content;
/// any other read error — an uninitialised store, I/O mid-read — stays an
/// error. When the check itself fails, the error carries both causes. `SRN`
/// N5: a held blob that does not read is named, key and cause, and stays an
/// error under the flag.
async fn read_entry_blob<R, RF, L, LF>(
    key: &str,
    read: R,
    is_local: L,
    missing: Option<&mut Vec<String>>,
) -> Result<Option<Vec<u8>>>
where
    R: Fn() -> RF,
    RF: std::future::Future<Output = Result<Vec<u8>>>,
    L: FnOnce() -> LF,
    LF: std::future::Future<Output = Result<bool>>,
{
    let e = match read().await {
        Ok(stored) => return Ok(Some(stored)),
        Err(e) => e,
    };
    let Some(missing) = missing else {
        return Err(e);
    };
    match is_local().await {
        Ok(false) => {
            missing.push(key.to_string());
            Ok(None)
        }
        // `DR` §6 K1, D6: held by the check after the read failed is, first, a
        // blob that completed mid-read — the download finished between the
        // two — and not a substrate error. It is read ONCE more; only a
        // second failure is a held blob that does not read (`SRN` N5).
        Ok(true) => match read().await {
            Ok(stored) => Ok(Some(stored)),
            Err(again) => Err(GuardianError::Other(format!(
                "the blob of '{key}' is held but cannot be read: {again} \
                 (`--leave-missing` covers content that is missing, \
                 not content that is unreadable)"
            ))),
        },
        Err(check) => Err(GuardianError::Other(format!("{e}; {check}"))),
    }
}

/// The loop of `GuardianDBDocumentStore::scan_raw_entries` without the node, as
/// [`refresh_in_place`] is the loop of [`refresh_doc_index`]: `read`, `is_local`
/// and `decode` are the store's `cat_bytes`, `blob_is_local` and
/// `decode_value`. Each entry comes back with its key and its decoded bytes.
///
/// Up to [`BLOB_READS_AT_ONCE`] blobs are read at once (noosphere `SRA` §4),
/// none of them twice at once ([`by_blob`]); what comes OUT is in document
/// order, whichever read returns first: the entries, the keys in `missing`, and
/// the first error, of a read or of `decode`, which ends the scan and drops the
/// reads still running. What a blob that does not read means is
/// [`read_entry_blob`]'s decision alone, asked for every entry until the blob
/// has been read.
async fn scan_blobs<H, E, R, RF, L, LF, D>(
    entries: Vec<(String, H, E)>,
    read: R,
    is_local: L,
    decode: D,
    mut missing: Option<&mut Vec<String>>,
) -> Result<Vec<(String, E, Vec<u8>)>>
where
    H: Clone + Eq + std::hash::Hash,
    R: Fn(&H) -> RF,
    RF: std::future::Future<Output = Result<Vec<u8>>>,
    L: Fn(&H) -> LF,
    LF: std::future::Future<Output = Result<bool>>,
    D: Fn(&str, Vec<u8>) -> Result<Vec<u8>>,
{
    // What was found for each entry, at its place in the document.
    let mut found: Vec<_> = entries.iter().map(|_| None).collect();
    let mut out = Vec::with_capacity(entries.len());
    let lossy = missing.is_some();
    let (read, is_local) = (&read, &is_local);
    let places = entries.into_iter().enumerate();
    let blobs = by_blob(places.map(|(at, (key, hash, entry))| (hash, (at, key, entry))));
    let mut reads = stream::iter(blobs)
        .map(|(hash, sharing)| async move {
            let mut answers = Vec::with_capacity(sharing.len());
            let mut sharing = sharing.into_iter();
            while let Some((at, key, entry)) = sharing.next() {
                // A list of its own per entry: the loop below joins them in order.
                let mut skipped = Vec::new();
                let stored = read_entry_blob(
                    &key,
                    || read(&hash),
                    || is_local(&hash),
                    lossy.then_some(&mut skipped),
                )
                .await;
                if let Ok(Some(bytes)) = &stored {
                    // Read once is read for every entry left, which ends the loop.
                    answers.extend(sharing.by_ref().map(|(at, key, entry)| {
                        (at, (key, entry, Ok(Some(bytes.clone())), Vec::new()))
                    }));
                }
                // The scan ends at this entry, before any later one of the blob.
                let ends = stored.is_err();
                answers.push((at, (key, entry, stored, skipped)));
                if ends {
                    break;
                }
            }
            answers
        })
        .buffered(BLOB_READS_AT_ONCE);

    for at in 0..found.len() {
        // Blobs come in the order of their first entries, so the next one that
        // returns is the one this entry waits for.
        while found[at].is_none()
            && let Some(answers) = reads.next().await
        {
            for (at, answer) in answers {
                found[at] = Some(answer);
            }
        }
        let (key, entry, stored, skipped) = found[at]
            .take()
            .expect("a blob answers all its entries up to the first error, which ends the scan");
        if let Some(missing) = missing.as_deref_mut() {
            missing.extend(skipped);
        }
        let Some(stored) = stored? else { continue };
        let decoded = decode(&key, stored)?;
        out.push((key, entry, decoded));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `read` for [`read_entry_blob`] that fails its first `fails` calls with
    /// an I/O-like error and then answers `bytes`.
    fn reads_after(
        fails: usize,
        bytes: &'static [u8],
    ) -> impl Fn() -> std::future::Ready<Result<Vec<u8>>> {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        move || {
            let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::ready(if n < fails {
                Err(GuardianError::Other("Error reading data: Error::Io".into()))
            } else {
                Ok(bytes.to_vec())
            })
        }
    }

    #[tokio::test]
    async fn a_held_blob_that_completes_mid_read_is_read_again_and_not_an_error() {
        // `DR` §6 K1, D6: the first read fails while the blob is still
        // arriving; by the check it is held. That is a blob that completed
        // mid-read, not an unreadable one.
        let mut missing = Vec::new();
        let got = read_entry_blob(
            "rev/de/aaa",
            reads_after(1, b"BYTES"),
            || std::future::ready(Ok(true)),
            Some(&mut missing),
        )
        .await
        .expect("a blob that completed mid-read is read, not an error");
        assert_eq!(got, Some(b"BYTES".to_vec()));
        assert!(missing.is_empty(), "and no key is skipped");
    }

    #[tokio::test]
    async fn a_held_blob_that_never_reads_stays_an_error() {
        // `SRN` N5: a held blob that does not read is named and stays an
        // error under the lossy flag.
        let mut missing = Vec::new();
        let err = read_entry_blob(
            "rev/de/aaa",
            reads_after(usize::MAX, b""),
            || std::future::ready(Ok(true)),
            Some(&mut missing),
        )
        .await
        .expect_err("a held blob that never reads is an error");
        assert!(
            err.to_string().contains("'rev/de/aaa' is held but cannot be read"),
            "{err}"
        );
        assert!(missing.is_empty());
    }

    #[tokio::test]
    async fn a_blob_that_is_not_local_is_a_skipped_and_named_key() {
        let mut missing = Vec::new();
        let got = read_entry_blob(
            "rev/de/aaa",
            reads_after(usize::MAX, b""),
            || std::future::ready(Ok(false)),
            Some(&mut missing),
        )
        .await
        .unwrap();
        assert_eq!(got, None);
        assert_eq!(missing, vec!["rev/de/aaa".to_string()]);
    }

    #[test]
    fn a_hand_built_clear_and_refill_loses_a_visible_key_the_swap_never_does() {
        // TWO HALVES IN ONE FUNCTION, so no fixture difference carries the
        // statement: the same index type, the same key, the same value —
        // only the way the map is replaced moves.
        //
        // The first half is the state the OLD path produces, built by
        // hand. It is not a test of dead code: it is what names that
        // state instead of describing it, and it is what stays behind as
        // the red proof once the production path stops producing it
        // (`LI §4 P3`).
        let index = Arc::new(DocumentStoreIndex::new());
        index.insert("k".to_string(), b"VISIBLE".to_vec());
        assert_eq!(index.get_value("k"), Some(b"VISIBLE".to_vec()));

        // HAND-BUILT, the old way: clear first, refill after.
        index.clear_all();
        assert_eq!(
            index.get_value("k"),
            None,
            "between the clear and the refill a key that WAS visible is gone \
             — and every reader polling the index sees exactly this"
        );
        index.insert("k".to_string(), b"VISIBLE".to_vec());

        // THE PRODUCTION WAY: one write, and the key never leaves.
        let mut next = HashMap::new();
        next.insert("k".to_string(), b"REBUILT".to_vec());
        index.replace_all(next);
        assert_eq!(
            index.get_value("k"),
            Some(b"REBUILT".to_vec()),
            "the swap is atomic against a reader: old value or new value, \
             never nothing"
        );
    }

    #[tokio::test]
    async fn a_key_stays_readable_while_the_rebuild_is_held_mid_flight() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // DETERMINISTIC, and that is the whole design of this gate: the
        // test controls the ORDER through a channel, so there is no
        // timing race and no "at N large enough it falls over". The
        // rebuild stops between entry 1 and entry 2 because the test says
        // so, and the reading happens while it stands there.
        let index = Arc::new(DocumentStoreIndex::new());
        index.insert("a".to_string(), b"OLD-A".to_vec());
        index.insert("b".to_string(), b"OLD-B".to_vec());

        let (reached_tx, mut reached_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let release = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
        let calls = Arc::new(AtomicUsize::new(0));

        let fetch = move |hash: String| {
            let reached_tx = reached_tx.clone();
            let release = Arc::clone(&release);
            let calls = Arc::clone(&calls);
            async move {
                // The SECOND entry: the first is already in the next map,
                // so the rebuild is genuinely mid-flight when it stops.
                if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                    reached_tx.send(()).await.unwrap();
                    let rx = release.lock().await.take().unwrap();
                    rx.await.unwrap();
                }
                Ok(format!("NEW-{hash}").into_bytes())
            }
        };

        let index_for_task = Arc::clone(&index);
        let task = tokio::spawn(async move {
            rebuild_from(
                &index_for_task,
                vec![
                    ("a".to_string(), "a".to_string()),
                    ("b".to_string(), "b".to_string()),
                ],
                fetch,
            )
            .await
        });

        reached_rx.recv().await.unwrap();

        // THE MEASUREMENT. The rebuild stands between its two entries.
        // Against the OLD form — `clear_all` before the loop — both of
        // these would be `None`, and a reader polling here would see an
        // index that had lost two keys it saw a moment ago.
        assert_eq!(
            index.get_value("a"),
            Some(b"OLD-A".to_vec()),
            "held mid-flight, the index still answers the COMPLETE old state"
        );
        assert_eq!(index.get_value("b"), Some(b"OLD-B".to_vec()));

        release_tx.send(()).unwrap();
        assert_eq!(task.await.unwrap(), 2, "both entries were fetched");
        assert_eq!(index.get_value("a"), Some(b"NEW-a".to_vec()));
        assert_eq!(index.get_value("b"), Some(b"NEW-b".to_vec()));
    }

    // THE THREE GATES BELOW CALL THE LOOP PRODUCTION RUNS. `LI`'s gates
    // held a building block nobody called (`LI §9`, the mutation probe that
    // left 902/902 green); `refresh_in_place` is the body of
    // `refresh_doc_index` minus the `get_many` and the mapping of its
    // entries, so a `clear_all` put back into it turns these red. The part
    // they cannot reach — the snapshot itself — is held from the outside by
    // `tests/doc_index_refresh.rs` through `Store::load`.

    #[tokio::test]
    async fn a_key_whose_fetch_fails_keeps_its_previous_value() {
        // The state F3 and F4 meet after a restart: the document already
        // names a newer entry for a key whose blob is not local yet. The old
        // form cleared the key and then could not refill it, so for the whole
        // of that rebuild the store read as holding no value at all.
        let index = DocumentStoreIndex::new();
        index.insert("a".to_string(), b"OLD-A".to_vec());
        index.insert("b".to_string(), b"OLD-B".to_vec());

        let fetch = |hash: String| async move {
            if hash == "a" {
                Err(GuardianError::Store("blob not local yet".to_string()))
            } else {
                Ok(format!("NEW-{hash}").into_bytes())
            }
        };
        let count = refresh_in_place(
            &index,
            vec![
                ("a".to_string(), Some("a".to_string())),
                ("b".to_string(), Some("b".to_string())),
            ],
            fetch,
        )
        .await;

        assert_eq!(count, 1, "only the fetch that returned counts");
        assert_eq!(
            index.get_value("a"),
            Some(b"OLD-A".to_vec()),
            "a failed fetch keeps what the index held — stale, but not absent"
        );
        assert_eq!(index.get_value("b"), Some(b"NEW-b".to_vec()));
    }

    #[tokio::test]
    async fn a_key_gone_from_the_document_leaves_the_index() {
        // The other half of "no clear": without it nothing removes a key,
        // so the refresh has to do it for the two ways a key leaves — a
        // deletion marker (`content_len() == 0`, here `None`) and no entry
        // in the snapshot at all.
        let index = DocumentStoreIndex::new();
        index.insert("kept".to_string(), b"OLD".to_vec());
        index.insert("deleted".to_string(), b"OLD".to_vec());
        index.insert("vanished".to_string(), b"OLD".to_vec());

        let fetch = |hash: String| async move { Ok(format!("NEW-{hash}").into_bytes()) };
        refresh_in_place(
            &index,
            vec![
                ("kept".to_string(), Some("kept".to_string())),
                ("deleted".to_string(), None),
            ],
            fetch,
        )
        .await;

        assert_eq!(index.get_value("kept"), Some(b"NEW-kept".to_vec()));
        assert_eq!(index.get_value("deleted"), None, "a deletion marker removes");
        assert_eq!(index.get_value("vanished"), None, "absence removes");
        assert_eq!(index.len(), 1);
    }

    #[tokio::test]
    async fn a_refresh_held_mid_flight_leaves_no_key_absent_and_a_local_write_standing() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // `LI T2`'s channel, pointed at the loop production runs. Held
        // between entry 1 and entry 2, the index has to show THREE things at
        // once: the fetched key already NEW (what the swap lost, `LI §10.6`),
        // the unfetched key still OLD (what the clear lost), and neither
        // absent.
        let index = Arc::new(DocumentStoreIndex::new());
        index.insert("a".to_string(), b"OLD-A".to_vec());
        index.insert("b".to_string(), b"OLD-B".to_vec());

        let (reached_tx, mut reached_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let release = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
        let calls = Arc::new(AtomicUsize::new(0));

        let fetch = move |hash: String| {
            let reached_tx = reached_tx.clone();
            let release = Arc::clone(&release);
            let calls = Arc::clone(&calls);
            async move {
                if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                    reached_tx.send(()).await.unwrap();
                    let rx = release.lock().await.take().unwrap();
                    rx.await.unwrap();
                }
                Ok(format!("NEW-{hash}").into_bytes())
            }
        };

        let index_for_task = Arc::clone(&index);
        let task = tokio::spawn(async move {
            refresh_in_place(
                &index_for_task,
                vec![
                    ("a".to_string(), Some("a".to_string())),
                    ("b".to_string(), Some("b".to_string())),
                ],
                fetch,
            )
            .await
        });

        reached_rx.recv().await.unwrap();

        assert_eq!(
            index.get_value("a"),
            Some(b"NEW-a".to_vec()),
            "a key is visible the moment its own fetch returns"
        );
        assert_eq!(
            index.get_value("b"),
            Some(b"OLD-B".to_vec()),
            "a key not fetched yet still answers its old value, never nothing"
        );

        // A LOCAL WRITE landing mid-flight — `put_impl` sets the index
        // directly — is not in the snapshot. It must outlive the refresh,
        // as it did under the clear, whose clear sat before the first
        // `await`: pruning at the END would widen the local-write race the
        // way the swap did (`LI §10.9` finding 5).
        index.insert("local".to_string(), b"LOCAL".to_vec());

        release_tx.send(()).unwrap();
        assert_eq!(task.await.unwrap(), 2);
        assert_eq!(index.get_value("b"), Some(b"NEW-b".to_vec()));
        assert_eq!(
            index.get_value("local"),
            Some(b"LOCAL".to_vec()),
            "a key written during the refresh survives it"
        );
    }

    /// Counts who is inside a read, and the most that ever were.
    #[derive(Default)]
    struct Inside {
        now: std::sync::atomic::AtomicUsize,
        peak: std::sync::atomic::AtomicUsize,
    }

    impl Inside {
        /// One read: in, once around the scheduler, out. Whoever else may
        /// start is started before the first one leaves.
        async fn visit(&self) {
            use std::sync::atomic::Ordering;
            let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            tokio::task::yield_now().await;
            self.now.fetch_sub(1, Ordering::SeqCst);
        }

        fn peak(&self) -> usize {
            self.peak.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// `n` closed gates; a read waits at its own until a permit is added.
    fn closed_gates(n: usize) -> Vec<tokio::sync::Semaphore> {
        (0..n).map(|_| tokio::sync::Semaphore::new(0)).collect()
    }

    /// A snapshot of the keys `0..n`, the content hash of each its own name,
    /// and an index that holds an old value for every one of them.
    fn a_snapshot_over_old_values(
        n: usize,
    ) -> (DocumentStoreIndex, Vec<(String, Option<String>)>) {
        let index = DocumentStoreIndex::new();
        for i in 0..n {
            index.insert(i.to_string(), b"OLD".to_vec());
        }
        let snapshot = (0..n).map(|i| (i.to_string(), Some(i.to_string())));
        (index, snapshot.collect())
    }

    #[tokio::test]
    async fn a_refresh_reads_up_to_sixteen_blobs_at_once_and_never_more() {
        // noosphere `SRA` §4.
        let (index, snapshot) = a_snapshot_over_old_values(40);
        let inside = Inside::default();

        let count = refresh_in_place(&index, snapshot, |_hash| async {
            inside.visit().await;
            Ok(b"NEW".to_vec())
        })
        .await;

        assert_eq!(count, 40, "every key is read");
        assert_eq!(inside.peak(), 16);
    }

    #[tokio::test]
    async fn a_key_is_readable_while_the_fifteen_beside_it_still_wait() {
        // noosphere `SRA` §4: a value is never collected until its
        // neighbours are there — the half of the swap that measured worse
        // (`refresh_doc_index`).
        let (index, snapshot) = a_snapshot_over_old_values(16);
        let gates = closed_gates(16);
        let gates = &gates;

        let mut refresh = std::pin::pin!(refresh_in_place(&index, snapshot, |hash| async move {
            let _through = gates[hash.parse::<usize>().unwrap()].acquire().await.unwrap();
            Ok(b"NEW".to_vec())
        }));
        assert!(futures::poll!(refresh.as_mut()).is_pending());
        gates[7].add_permits(1);
        assert!(futures::poll!(refresh.as_mut()).is_pending());

        for i in 0..16 {
            let expected = if i == 7 { b"NEW" } else { b"OLD" };
            assert_eq!(
                index.get_value(&i.to_string()),
                Some(expected.to_vec()),
                "key {i} while only the read of key 7 has returned"
            );
        }

        for gate in gates {
            gate.add_permits(1);
        }
        assert_eq!(refresh.await, 16);
    }

    #[tokio::test]
    async fn one_failing_blob_among_sixteen_keeps_its_value_and_costs_no_other() {
        let (index, snapshot) = a_snapshot_over_old_values(16);

        let count = refresh_in_place(&index, snapshot, |hash| async move {
            if hash == "7" {
                Err(GuardianError::Store("blob not local yet".to_string()))
            } else {
                Ok(b"NEW".to_vec())
            }
        })
        .await;

        assert_eq!(count, 15);
        for i in 0..16 {
            let expected = if i == 7 { b"OLD" } else { b"NEW" };
            assert_eq!(index.get_value(&i.to_string()), Some(expected.to_vec()), "key {i}");
        }
    }

    /// The entries `0..n` of a scan, each keyed by its own number, which is
    /// its content hash as well.
    fn scan_entries_of(n: usize) -> Vec<(String, usize, usize)> {
        (0..n).map(|i| (i.to_string(), i, i)).collect()
    }

    /// `decode` of a store without a codec.
    fn as_stored(_key: &str, stored: Vec<u8>) -> Result<Vec<u8>> {
        Ok(stored)
    }

    fn unreadable(i: usize) -> GuardianError {
        GuardianError::Other(format!("blob {i} does not read"))
    }

    #[tokio::test]
    async fn a_scan_reads_up_to_sixteen_blobs_at_once_and_never_more() {
        // noosphere `SRA` §4.
        let inside = &Inside::default();
        let found = scan_blobs(
            scan_entries_of(40),
            |_| async {
                inside.visit().await;
                Ok(b"BYTES".to_vec())
            },
            |_| std::future::ready(Ok(true)),
            as_stored,
            None,
        )
        .await
        .unwrap();
        assert_eq!(found.len(), 40);
        assert_eq!(inside.peak(), 16);
    }

    #[tokio::test]
    async fn a_scan_answers_in_document_order_whatever_returns_first() {
        // Every read waits until the one BEHIND it has finished; 1 and 4 are
        // not local.
        let gates = &closed_gates(6);
        gates[5].add_permits(1);
        let finished = &parking_lot::Mutex::new(Vec::new());
        let mut missing = Vec::new();

        let found = scan_blobs(
            scan_entries_of(6),
            |&i| async move {
                let _through = gates[i].acquire().await.unwrap();
                finished.lock().push(i);
                if i > 0 {
                    gates[i - 1].add_permits(1);
                }
                if i == 1 || i == 4 {
                    Err(unreadable(i))
                } else {
                    Ok(vec![i as u8])
                }
            },
            |_| std::future::ready(Ok(false)),
            as_stored,
            Some(&mut missing),
        )
        .await
        .unwrap();

        assert_eq!(*finished.lock(), [5, 4, 3, 2, 1, 0], "the reads finish in reverse");
        let expected = [0, 2, 3, 5].map(|i: usize| (i.to_string(), i, vec![i as u8]));
        assert_eq!(found, expected);
        assert_eq!(missing, ["1", "4"]);
    }

    #[tokio::test]
    async fn a_scan_ends_with_the_first_error_in_document_order() {
        // Entry 3 cannot fail before entry 7 has.
        let seventh_failed = &tokio::sync::Semaphore::new(0);
        let err = scan_blobs(
            scan_entries_of(10),
            |&i| async move {
                match i {
                    3 => {
                        let _through = seventh_failed.acquire().await.unwrap();
                        Err(unreadable(3))
                    }
                    7 => {
                        seventh_failed.add_permits(1);
                        Err(unreadable(7))
                    }
                    _ => Ok(b"BYTES".to_vec()),
                }
            },
            |_| std::future::ready(Ok(false)),
            as_stored,
            None,
        )
        .await
        .expect_err("without `missing` a blob that does not read ends the scan");
        assert!(err.to_string().contains("blob 3 does not read"), "{err}");
    }

    #[tokio::test]
    async fn an_entry_that_does_not_decode_ends_a_scan_before_a_later_failed_read() {
        // Decoding is part of the document order too: entry 2 is read but
        // does not decode, entry 5 does not read.
        let err = scan_blobs(
            scan_entries_of(8),
            |&i| {
                std::future::ready(if i == 5 {
                    Err(unreadable(5))
                } else {
                    Ok(b"BYTES".to_vec())
                })
            },
            |_| std::future::ready(Ok(true)),
            |key, stored| {
                if key == "2" {
                    Err(GuardianError::Store("entry 2 does not decode".to_string()))
                } else {
                    Ok(stored)
                }
            },
            None,
        )
        .await
        .expect_err("an entry that does not decode ends the scan");
        assert!(err.to_string().contains("entry 2 does not decode"), "{err}");
    }

    #[tokio::test]
    async fn a_lossy_scan_skips_only_a_blob_that_is_not_there() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Entry 0 reads, 1 is not local, 2 is held and its first read fails,
        // and in the second world 3 is held and never reads.
        let scan = async |n: usize, missing: &mut Vec<String>| {
            let reads_of_2 = &AtomicUsize::new(0);
            scan_blobs(
                scan_entries_of(n),
                |&i| {
                    let fails = match i {
                        0 => false,
                        2 => reads_of_2.fetch_add(1, Ordering::SeqCst) == 0,
                        _ => true,
                    };
                    std::future::ready(if fails {
                        Err(unreadable(i))
                    } else {
                        Ok(vec![i as u8])
                    })
                },
                |&i| std::future::ready(Ok(i != 1)),
                as_stored,
                Some(missing),
            )
            .await
        };

        let mut missing = Vec::new();
        let found = scan(3, &mut missing).await.unwrap();
        let expected = [0, 2].map(|i: usize| (i.to_string(), i, vec![i as u8]));
        assert_eq!(found, expected, "a held blob is read once more");
        assert_eq!(missing, ["1"], "only a blob that is not local is missing");

        let err = scan(4, &mut Vec::new())
            .await
            .expect_err("a held blob that never reads is an error, not a gap");
        assert!(err.to_string().contains("'3' is held but cannot be read"), "{err}");
    }

    /// Sixty entries `(key, hash)`: the first twenty name one blob, `0`, the
    /// others one each.
    fn sixty_of_which_twenty_share_a_blob() -> impl Iterator<Item = (String, usize)> {
        (0..60).map(|i| (i.to_string(), if i < 20 { 0 } else { i }))
    }

    #[tokio::test]
    async fn a_refresh_never_reads_one_blob_twice_at_once() {
        // noosphere `SRA` §4: the blob store refuses a read of a blob that
        // too many are asking for (`BLOB_READS_AT_ONCE`).
        let index = DocumentStoreIndex::new();
        let snapshot = sixty_of_which_twenty_share_a_blob()
            .map(|(key, hash)| (key, Some(hash.to_string())))
            .collect();
        let (all, shared) = (&Inside::default(), &Inside::default());

        let mut refresh = std::pin::pin!(refresh_in_place(&index, snapshot, |hash| async move {
            if hash == "0" {
                futures::join!(all.visit(), shared.visit());
            } else {
                all.visit().await;
            }
            Ok(hash.into_bytes())
        }));
        assert!(futures::poll!(refresh.as_mut()).is_pending());
        assert_eq!(all.peak(), 16, "twins that wait keep no other blob out");

        assert_eq!(refresh.await, 60);
        assert_eq!(shared.peak(), 1, "one blob, one read at a time");
        assert_eq!(all.peak(), 16);
        for (key, hash) in sixty_of_which_twenty_share_a_blob() {
            let expected = Some(hash.to_string().into_bytes());
            assert_eq!(index.get_value(&key), expected, "key {key}");
        }
    }

    #[tokio::test]
    async fn a_scan_never_reads_one_blob_twice_at_once() {
        let entries = sixty_of_which_twenty_share_a_blob()
            .map(|(key, hash)| (key, hash, hash))
            .collect();
        let (all, shared) = (&Inside::default(), &Inside::default());

        let mut scan = std::pin::pin!(scan_blobs(
            entries,
            |&hash| async move {
                if hash == 0 {
                    futures::join!(all.visit(), shared.visit());
                } else {
                    all.visit().await;
                }
                Ok(vec![hash as u8])
            },
            |_| std::future::ready(Ok(true)),
            as_stored,
            None,
        ));
        assert!(futures::poll!(scan.as_mut()).is_pending());
        assert_eq!(all.peak(), 16, "twins that wait keep no other blob out");

        let expected: Vec<_> = sixty_of_which_twenty_share_a_blob()
            .map(|(key, hash)| (key, hash, vec![hash as u8]))
            .collect();
        assert_eq!(scan.await.unwrap(), expected);
        assert_eq!(shared.peak(), 1, "one blob, one read at a time");
        assert_eq!(all.peak(), 16);
    }

    #[tokio::test]
    async fn a_failed_read_of_a_shared_blob_costs_only_the_key_it_was_made_for() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let index = DocumentStoreIndex::new();
        for key in ["a", "b", "c", "d"] {
            index.insert(key.to_string(), b"OLD".to_vec());
        }
        let snapshot = ["a", "b", "c", "d"].map(|key| (key.to_string(), Some("one".to_string())));
        let reads = AtomicUsize::new(0);

        let count = refresh_in_place(&index, snapshot.to_vec(), |_hash| {
            let first = reads.fetch_add(1, Ordering::SeqCst) == 0;
            std::future::ready(if first {
                Err(GuardianError::Store("blob not local yet".to_string()))
            } else {
                Ok(b"NEW".to_vec())
            })
        })
        .await;

        assert_eq!(count, 3);
        assert_eq!(index.get_value("a"), Some(b"OLD".to_vec()));
        for key in ["b", "c", "d"] {
            assert_eq!(index.get_value(key), Some(b"NEW".to_vec()), "key {key}");
        }
    }

    #[tokio::test]
    async fn entries_that_share_a_blob_keep_their_places_in_a_scan() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Entries 0, 2 and 4 name one blob, which is not there; 1 and 3 read.
        // Then the shared blob arrives after the look for entry 0, held and
        // unreadable, and entry 3 does not read either.
        let scan = async |arrives: bool, reads: bool, decodes: bool, missing: &mut Vec<String>| {
            let looks = &AtomicUsize::new(0);
            let hashes = [0, 1, 0, 3, 0].into_iter().enumerate();
            scan_blobs(
                hashes.map(|(i, hash)| (i.to_string(), hash, i)).collect(),
                |&hash| {
                    std::future::ready(if hash == 0 || (!reads && hash == 3) {
                        Err(unreadable(hash))
                    } else {
                        Ok(vec![hash as u8])
                    })
                },
                |&hash| {
                    // The shared blob is held from the third look on.
                    let looked = hash == 0 && looks.fetch_add(1, Ordering::SeqCst) >= 2;
                    std::future::ready(Ok(arrives && (hash == 3 || looked)))
                },
                |key, stored| {
                    if !decodes && key == "3" {
                        Err(GuardianError::Store("entry 3 does not decode".to_string()))
                    } else {
                        Ok(stored)
                    }
                },
                Some(missing),
            )
            .await
        };

        let mut missing = Vec::new();
        let found = scan(false, true, true, &mut missing).await.unwrap();
        let expected = [1, 3].map(|i: usize| (i.to_string(), i, vec![i as u8]));
        assert_eq!(found, expected);
        assert_eq!(missing, ["0", "2", "4"], "every key of the blob is named");

        let mut missing = Vec::new();
        let err = scan(true, false, true, &mut missing).await.unwrap_err();
        assert!(
            err.to_string().contains("'3' is held"),
            "entry 3 stands before entry 4, whose blob is read with entry 0's: {err}"
        );
        assert_eq!(missing, ["0", "2"], "nothing behind the error is named");

        let mut missing = Vec::new();
        let err = scan(true, true, false, &mut missing).await.unwrap_err();
        assert!(
            err.to_string().contains("entry 3 does not decode"),
            "the decode error stands between entries 2 and 4 of one blob: {err}"
        );
        assert_eq!(missing, ["0", "2"]);
    }
}
