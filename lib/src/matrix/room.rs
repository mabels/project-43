use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result};
use matrix_sdk::{
    config::SyncSettings,
    deserialized_responses::TimelineEventKind,
    room::{MessagesOptions, Room},
    ruma::{
        events::room::message::{
            MessageType, OriginalSyncRoomMessageEvent, RoomMessageEventContent,
        },
        OwnedEventId, OwnedRoomAliasId, OwnedRoomId, OwnedUserId, RoomAliasId, RoomId,
        RoomOrAliasId, UInt,
    },
    Client, LoopCtrl,
};

// ── JoinResult ────────────────────────────────────────────────────────────────

/// Result returned by [`join_room`].
pub struct JoinResult {
    /// Canonical ID of the room that was joined.
    pub room_id: OwnedRoomId,
    /// Whether the room has an active `m.room.encryption` state event.
    pub is_encrypted: bool,
    /// Human-readable room name, if set.
    pub name: Option<String>,
    /// Canonical alias, if set.
    pub alias: Option<String>,
}

// ── Room resolution ───────────────────────────────────────────────────────────

/// Resolve a room string to an [`OwnedRoomId`].
///
/// Accepts three formats:
/// - `!localpart:server` — canonical room ID, parsed directly.
/// - `#alias:server` — room alias, resolved via the homeserver.
/// - `#alias` or bare `alias` — appends `:` + the homeserver domain.
///
/// The client must be connected (session restored or login complete) for alias
/// resolution.
pub async fn resolve_room_id(client: &Client, room: &str) -> Result<OwnedRoomId> {
    // Canonical room ID — return immediately.
    if room.starts_with('!') {
        return RoomId::parse(room).with_context(|| format!("Invalid room ID: {room}"));
    }

    // Build a qualified alias string.
    let alias_str: String = if room.starts_with('#') {
        room.to_owned()
    } else {
        // Bare name — prepend '#' and append homeserver domain.
        let server = client
            .homeserver()
            .host_str()
            .context("Homeserver URL has no host")?
            .to_owned();
        format!("#{room}:{server}")
    };

    let alias = <&RoomAliasId>::try_from(alias_str.as_str())
        .with_context(|| format!("Invalid room alias: {alias_str}"))?;

    let response = client
        .resolve_room_alias(alias)
        .await
        .with_context(|| format!("Failed to resolve room alias {alias_str}"))?;

    Ok(response.room_id)
}

// ── List rooms ────────────────────────────────────────────────────────────────

/// A brief summary of a joined room.
pub struct RoomInfo {
    pub room_id: OwnedRoomId,
    /// Human-readable name, if the room has one set.
    pub name: Option<String>,
    /// Canonical alias, if the room has one set.
    pub alias: Option<String>,
}

/// Return summary info for every joined room the client knows about.
pub fn list_joined_rooms(client: &Client) -> Vec<RoomInfo> {
    client
        .joined_rooms()
        .into_iter()
        .map(|room| RoomInfo {
            room_id: room.room_id().to_owned(),
            name: room.name(),
            alias: room.canonical_alias().map(|a| a.to_string()),
        })
        .collect()
}

// ── Send ─────────────────────────────────────────────────────────────────────

/// Send a plain-text message to the given room ID.
///
/// The client must have been synced at least once so the room appears in
/// session state.
/// Send a plain-text message and return the Matrix event ID of the sent event.
pub async fn send_message(client: &Client, room_id: &RoomId, text: &str) -> Result<String> {
    let room = get_room(client, room_id)?;
    let resp = room
        .send(RoomMessageEventContent::text_plain(text))
        .await
        .context("Failed to send message")?;
    Ok(resp.event_id.to_string())
}

// ── Listen ────────────────────────────────────────────────────────────────────

/// A sync token that marks how far through the room timeline the caller has
/// read.  Persist this between runs and pass it back as `since` to receive
/// only new messages.
pub type ListenPointer = String;

/// True if `e` is a well-formed Matrix client-API error response (the
/// request reached the homeserver and was rejected with an `errcode`),
/// as opposed to a network/timeout/connection failure.
fn is_stale_pointer_error(e: &matrix_sdk::Error) -> bool {
    e.client_api_error_kind().is_some()
}

/// Bound placed on individual catch-up requests (the anchor `sync_once`
/// and each backward-pagination `room.messages()` page) in the `Some(token)`
/// branch of [`listen`]. Chosen to be strictly less than matrix-sdk's own
/// default per-request timeout (30s, see `DEFAULT_REQUEST_TIMEOUT` in
/// `vendor/matrix-sdk/src/http_client/mod.rs`) so *we* control what happens
/// on expiry instead of just re-surfacing the SDK's own timeout error.
const CATCH_UP_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Outcome of a bounded catch-up request, collapsing two distinct failure
/// causes into one recoverable case: [`CatchUpFailure::Recoverable`] means
/// nothing else about this specific `since` token/gap will help — either the
/// server said so directly (rejected pagination token/range), or the
/// request just never completed within [`CATCH_UP_REQUEST_TIMEOUT`].
///
/// The latter matters because a stored `since` token can point into a
/// region of room history that server-side retention purges (see
/// `docs/decisions/0006-synapse-message-retention.md`) or client-issued
/// redaction (`redact_event` / `purge_room_history`) have since made
/// expensive or impossible for the server to walk through — this can
/// surface as an outright rejection *or* as the request simply taking far
/// longer than normal (observed: a `/messages` backward-pagination request
/// against a stale token exceeding the SDK's flat 30s timeout, even though
/// the homeserver is otherwise fast and reachable — a longer client-side
/// timeout would not help, since the request itself may never complete in
/// reasonable time). Either way, retrying with the *same* token again is
/// pointless, so both cases fall back the same way: abandon catch-up for
/// this pointer and resync from the current live position.
enum CatchUpFailure {
    Recoverable,
    Fatal(matrix_sdk::Error),
}

async fn bounded_catch_up_request<T>(
    fut: impl std::future::Future<Output = matrix_sdk::Result<T>>,
) -> std::result::Result<T, CatchUpFailure> {
    match tokio::time::timeout(CATCH_UP_REQUEST_TIMEOUT, fut).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) if is_stale_pointer_error(&e) => Err(CatchUpFailure::Recoverable),
        Ok(Err(e)) => Err(CatchUpFailure::Fatal(e)),
        Err(_elapsed) => Err(CatchUpFailure::Recoverable),
    }
}

/// Subscribe to plain-text messages in `room_id`, blocking until interrupted.
///
/// ## Catch-up behaviour
///
/// - `since = None` — paginate the full room history from the beginning,
///   emit every plain-text message oldest-first via `on_message`, then go
///   live.
/// - `since = Some(token)` — perform a single forward sync from `token`,
///   emit any messages that arrived since that token, then go live.
///
/// ## Return value
///
/// Returns the last [`ListenPointer`] observed before the sync loop exits
/// (Ctrl-C or error).  Persist this and pass it back as `since` on the
/// next invocation so only new messages are delivered.
///
/// ## Callback
///
/// `on_message(sender, body, ts_ms, event_id)` is called for every
/// qualifying message — catch-up and live — oldest first.  `event_id` is
/// the Matrix event ID (`$…`) of the m.room.message event; consumers can
/// pass it to `redact_event` / `redact_room_event` after processing to
/// clean up the room.  The closure must be `Send + Sync + 'static` because
/// it is shared with the event-handler thread.
pub async fn listen<F, P>(
    client: &Client,
    room_id: &RoomId,
    since: Option<&str>,
    on_message: F,
    on_pointer: P,
) -> Result<ListenPointer>
where
    // F: called with (sender, body, origin_server_ts_ms, event_id) for each message.
    F: Fn(OwnedUserId, String, u64, String) + Send + Sync + 'static,
    // P: called with the latest `next_batch` token on every sync batch.
    P: Fn(String) + Send + Sync + 'static,
{
    let on_message = Arc::new(on_message);
    let on_pointer = Arc::new(on_pointer);

    // ── Catch-up ──────────────────────────────────────────────────────────
    let initial_token: String = match since {
        // ── Full history ─────────────────────────────────────────────────
        // Anchor current position with a quick sync, then backward-paginate
        // the entire timeline.  The sync token from this initial sync is
        // used to start the live loop so no events fall through the gap.
        None => {
            let sync_resp = client
                .sync_once(SyncSettings::default().timeout(Duration::ZERO))
                .await
                .context("Initial sync before history pagination failed")?;

            let room = get_room(client, room_id)?;
            let mut all: Vec<(OwnedUserId, String, u64, String)> = Vec::new();
            let mut from: Option<String> = None;

            // Paginate backward until the server signals we've reached the
            // beginning (end == None).  The server caps `limit` per page;
            // we use 100 and loop.
            loop {
                // MessagesOptions is #[non_exhaustive].
                let mut opts = MessagesOptions::backward();
                opts.limit = UInt::try_from(100u64).unwrap_or(UInt::MAX);
                opts.from = from.clone();

                let page = room
                    .messages(opts)
                    .await
                    .context("Failed to fetch message history page")?;

                for ev in page.chunk {
                    if let Some(quad) = extract_text_event(&ev) {
                        all.push(quad);
                    }
                }

                match page.end {
                    None => break, // beginning of room reached
                    Some(t) => from = Some(t),
                }
            }

            // `backward()` yields newest-first; reverse to oldest-first.
            all.reverse();
            for (sender, body, ts_ms, event_id) in all {
                on_message(sender, body, ts_ms, event_id);
            }

            sync_resp.next_batch
        }

        // ── Since a previous pointer ──────────────────────────────────────
        // Anchor the live-tail start position with a quick zero-timeout
        // sync from `token`, then fill the catch-up window via backward
        // pagination.
        //
        // Why not rely on the sync's own event handlers for catch-up?
        // The Matrix server caps the number of timeline events in a single
        // sync response.  When many events accumulated while the UI was
        // offline, the response has `limited: true` and silently omits
        // older events.  An event-handler approach would miss everything
        // that fell off the end of that limited window.
        //
        // Backward pagination with `to = token` fetches ALL events since
        // `token` in 100-event pages, regardless of how many accumulated.
        //
        // A stored `token` can go stale (see [`CatchUpFailure`] for why, and
        // why both failure modes fall back the same way): the anchor sync
        // and every pagination page below are wrapped in
        // [`bounded_catch_up_request`] so a broken token can't wedge this
        // call forever.
        Some(token) => {
            let resp = match bounded_catch_up_request(
                client.sync_once(SyncSettings::default().token(token).timeout(Duration::ZERO)),
            )
            .await
            {
                Ok(resp) => resp,
                Err(CatchUpFailure::Recoverable) => {
                    eprintln!(
                        "[p43::matrix] stored sync pointer for {room_id} could not be \
                         resolved (rejected by server, or no response within \
                         {CATCH_UP_REQUEST_TIMEOUT:?}) — resyncing from current position, \
                         catch-up history skipped"
                    );
                    client
                        .sync_once(SyncSettings::default().timeout(Duration::ZERO))
                        .await
                        .context("Fallback sync after catch-up anchor failure failed")?
                }
                Err(CatchUpFailure::Fatal(e)) => {
                    return Err(anyhow::Error::new(e)).context("Catch-up sync failed");
                }
            };

            let next_batch = resp.next_batch.clone();

            // Paginate backwards from `next_batch` (the anchor) to `token`
            // (the stored pointer) to collect every event in the gap.
            let room = get_room(client, room_id)?;
            let mut all: Vec<(OwnedUserId, String, u64, String)> = Vec::new();
            let mut from: Option<String> = Some(next_batch.clone());

            loop {
                let mut opts = MessagesOptions::backward();
                opts.limit = UInt::try_from(100u64).unwrap_or(UInt::MAX);
                opts.from = from.clone();
                opts.to = Some(token.to_string());

                let page = match bounded_catch_up_request(room.messages(opts)).await {
                    Ok(page) => page,
                    Err(CatchUpFailure::Recoverable) => {
                        eprintln!(
                            "[p43::matrix] catch-up pagination for {room_id} could not \
                             continue (server rejected the gap, or no response within \
                             {CATCH_UP_REQUEST_TIMEOUT:?}) — accepting partial catch-up"
                        );
                        break;
                    }
                    Err(CatchUpFailure::Fatal(e)) => {
                        return Err(anyhow::Error::new(e))
                            .context("Failed to fetch catch-up history page");
                    }
                };

                for ev in &page.chunk {
                    if let Some(quad) = extract_text_event(ev) {
                        all.push(quad);
                    }
                }

                // Stop when the server signals there is nothing older
                // (end == None) or the page is empty (reached `to` token).
                match (page.chunk.is_empty(), page.end) {
                    (_, None) | (true, _) => break,
                    (false, Some(t)) => from = Some(t),
                }
            }

            // Backward pagination delivers newest-first; deliver oldest-first
            // to the caller so messages are processed in chronological order.
            all.reverse();
            for (sender, body, ts_ms, event_id) in all {
                on_message(sender, body, ts_ms, event_id);
            }

            next_batch
        }
    };

    // ── Live tail ─────────────────────────────────────────────────────────
    // Save the handle so we can deregister when the sync loop exits.
    // Without this, the handler keeps an Arc to `on_message` (which captures
    // `external_tx`) alive inside the matrix-sdk client indefinitely, blocking
    // the bus pipeline from tearing down and the FRB sink from closing.
    let live_handle = client.add_room_event_handler(room_id, {
        let cb = Arc::clone(&on_message);
        move |ev: OriginalSyncRoomMessageEvent, _room: Room| {
            let cb = Arc::clone(&cb);
            async move {
                let MessageType::Text(ref text) = ev.content.msgtype else {
                    return;
                };
                let ts_ms = u64::from(ev.origin_server_ts.get());
                let event_id = ev.event_id.to_string();
                cb(ev.sender.clone(), text.body.clone(), ts_ms, event_id);
            }
        }
    });

    // Track the latest sync token so we can return it when the loop exits.
    let last_token = Arc::new(Mutex::new(initial_token.clone()));

    // 2 s long-poll: server returns immediately on new events, timeout only
    // applies when the room is idle.  Keeps worst-case receive latency ≤ 2 s.
    let sync_result = client
        .sync_with_callback(
            SyncSettings::default()
                .token(initial_token)
                .timeout(Duration::from_secs(2)),
            {
                let last_token = Arc::clone(&last_token);
                let on_pointer = Arc::clone(&on_pointer);
                move |resp| {
                    let last_token = Arc::clone(&last_token);
                    let on_pointer = Arc::clone(&on_pointer);
                    async move {
                        let token = resp.next_batch.clone();
                        *last_token.lock().unwrap() = resp.next_batch;
                        // File I/O off the async path — the next poll starts
                        // immediately without waiting for the write to finish.
                        tokio::task::spawn_blocking(move || on_pointer(token));
                        LoopCtrl::Continue
                    }
                }
            },
        )
        .await
        .context("Sync loop terminated unexpectedly");

    // Deregister before propagating any error so the `on_message` closure
    // (and the `external_tx` it captures) are released promptly, letting the
    // bus pipeline wind down and the FRB sink close on the Dart side.
    client.remove_event_handler(live_handle);

    sync_result?;

    let token = Arc::try_unwrap(last_token)
        .map_err(|_| anyhow::anyhow!("last_token Arc still shared after sync exit"))?
        .into_inner()
        .unwrap();

    Ok(token)
}

// ── Join ──────────────────────────────────────────────────────────────────────

/// Join a room and return its basic metadata.
///
/// Accepts three formats:
/// - `!localpart:server` — canonical room ID.
/// - `#alias:server`    — qualified room alias.
/// - bare `name`        — expanded to `#name:<homeserver>`.
///
/// Unlike [`resolve_room_id`], this function does **not** pre-resolve the
/// alias before joining.  It passes the alias directly to
/// `POST /join/{roomIdOrAlias}` so the homeserver handles federation
/// in-band — avoiding the 404 that `GET /directory/room/{alias}` can return
/// for aliases the local server hasn't cached yet.
pub async fn join_room(client: &Client, room_spec: &str) -> Result<JoinResult> {
    // Build a fully-qualified room ID or alias string.
    let id_or_alias_str: String = if room_spec.starts_with('!') || room_spec.starts_with('#') {
        if room_spec.contains(':') {
            room_spec.to_owned()
        } else {
            let server = client
                .homeserver()
                .host_str()
                .context("Homeserver URL has no host")?
                .to_owned();
            format!("{room_spec}:{server}")
        }
    } else {
        // Bare name → qualified alias on the homeserver domain.
        let server = client
            .homeserver()
            .host_str()
            .context("Homeserver URL has no host")?
            .to_owned();
        format!("#{room_spec}:{server}")
    };

    let id_or_alias = <&RoomOrAliasId>::try_from(id_or_alias_str.as_str())
        .with_context(|| format!("Invalid room ID or alias: {id_or_alias_str}"))?;

    // Single request: the homeserver resolves the alias and joins, including
    // federation to remote servers if needed.
    let joined = client
        .join_room_by_id_or_alias(id_or_alias, &[])
        .await
        .with_context(|| format!("Failed to join {id_or_alias_str}"))?;

    let room_id = joined.room_id().to_owned();

    // Pull down room state so encryption event, name and alias are visible.
    client
        .sync_once(SyncSettings::default().timeout(std::time::Duration::ZERO))
        .await
        .context("Sync after join failed")?;

    let room = get_room(client, &room_id)?;

    let enc = room
        .latest_encryption_state()
        .await
        .context("Could not determine room encryption state")?;

    Ok(JoinResult {
        room_id,
        is_encrypted: enc.is_encrypted(),
        name: room.name(),
        alias: room.canonical_alias().map(|a| a.to_string()),
    })
}

// ── Set alias ─────────────────────────────────────────────────────────────────

/// Register `alias_spec` as a room alias pointing at `room_spec`.
///
/// Both arguments accept the same formats as [`resolve_room_id`]:
/// canonical ID, qualified alias, or bare name.
///
/// The alias is qualified against the homeserver domain if no server part is
/// given (e.g. `my-room` → `#my-room:<homeserver>`).
///
/// Returns the canonical alias string that was registered.
pub async fn set_room_alias(
    client: &Client,
    room_spec: &str,
    alias_spec: &str,
) -> Result<OwnedRoomAliasId> {
    let room_id = resolve_room_id(client, room_spec).await?;

    // Build fully-qualified alias string.
    let alias_str: String = if alias_spec.starts_with('#') {
        alias_spec.to_owned()
    } else {
        let server = client
            .homeserver()
            .host_str()
            .context("Homeserver URL has no host")?
            .to_owned();
        format!("#{alias_spec}:{server}")
    };

    let alias = <&RoomAliasId>::try_from(alias_str.as_str())
        .with_context(|| format!("Invalid room alias: {alias_str}"))?;

    client
        .create_room_alias(alias, &room_id)
        .await
        .with_context(|| format!("Failed to register alias {alias_str} → {room_id}"))?;

    Ok(alias.to_owned())
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn get_room(client: &Client, room_id: &RoomId) -> Result<Room> {
    client
        .get_room(room_id)
        .with_context(|| format!("Room {room_id} not found — are you a member?"))
}

/// Try to extract a `(sender, body, origin_server_ts_ms, event_id)` quad from a
/// [`TimelineEvent`].
///
/// Returns `Some` only for plain-text `m.room.message` events; silently
/// drops state events, redactions, reactions, and encrypted messages.
///
/// [`TimelineEvent`]: matrix_sdk::deserialized_responses::TimelineEvent
fn extract_text_event(
    ev: &matrix_sdk::deserialized_responses::TimelineEvent,
) -> Option<(OwnedUserId, String, u64, String)> {
    // Extract raw JSON regardless of kind so we can read origin_server_ts
    // and event_id without fighting the ruma type hierarchy.
    let raw: serde_json::Value = match &ev.kind {
        TimelineEventKind::PlainText { event } => serde_json::from_str(event.json().get()).ok()?,
        TimelineEventKind::Decrypted(dec) => serde_json::from_str(dec.event.json().get()).ok()?,
        _ => return None,
    };

    if raw["type"].as_str() != Some("m.room.message") {
        return None;
    }
    if raw["content"]["msgtype"].as_str() != Some("m.text") {
        return None;
    }

    let sender: OwnedUserId = raw["sender"].as_str()?.try_into().ok()?;
    let body: String = raw["content"]["body"].as_str()?.to_owned();
    let ts_ms: u64 = raw["origin_server_ts"].as_u64()?;
    let event_id: String = raw["event_id"].as_str()?.to_owned();

    Some((sender, body, ts_ms, event_id))
}

// ── Redact ────────────────────────────────────────────────────────────────────

/// Redact a single event by its Matrix event ID.
///
/// Used by consumers to clean up processed transaction messages from the room.
/// Errors are returned to the caller; they should log and skip rather than
/// treating them as fatal (the event may already be redacted or the user may
/// lack permission).
pub async fn redact_event(client: &Client, room_id: &RoomId, event_id: &str) -> Result<()> {
    let room = get_room(client, room_id)?;
    let eid: OwnedEventId = event_id
        .try_into()
        .with_context(|| format!("Invalid event ID: {event_id}"))?;
    room.redact(&eid, None, None)
        .await
        .with_context(|| format!("Failed to redact event {event_id}"))?;
    Ok(())
}

// ── Purge ─────────────────────────────────────────────────────────────────────

/// Redact all `m.room.message` events in `room_id` whose
/// `origin_server_ts` is older than `older_than_ms` (Unix timestamp, ms).
///
/// State events (m.room.create, m.room.member, …) are never touched.
/// Message content is not inspected — any m.room.message older than the
/// cutoff is redacted regardless of body.
///
/// Returns the number of events successfully redacted.
/// Errors from individual redactions are logged and skipped.
pub async fn purge_room_history(
    client: &Client,
    room_id: &RoomId,
    older_than_ms: u64,
) -> Result<usize> {
    let room = get_room(client, room_id)?;
    let mut redacted = 0usize;
    let mut from: Option<String> = None;

    let mut page_num = 0usize;
    let mut total_seen = 0usize;

    loop {
        let mut opts = MessagesOptions::backward();
        opts.limit = UInt::try_from(100u64).unwrap_or(UInt::MAX);
        opts.from = from.clone();

        let page = room
            .messages(opts)
            .await
            .context("Failed to fetch message history page during purge")?;

        page_num += 1;
        let chunk_len = page.chunk.len();
        total_seen += chunk_len;
        eprintln!(
            "[p43::matrix] purge page {page_num}: {chunk_len} event(s), end={:?}",
            page.end.as_deref().map(|t| &t[..t.len().min(16)])
        );

        if chunk_len == 0 {
            break;
        }

        for ev in &page.chunk {
            // Parse raw JSON from any event kind — we only need event_id,
            // type, and origin_server_ts; we never inspect the message body.
            // UnableToDecrypt carries the outer m.room.encrypted envelope,
            // which is exactly what we need to extract the timestamp and
            // event_id for redaction (content stays opaque).
            let raw: serde_json::Value = match &ev.kind {
                TimelineEventKind::PlainText { event } => {
                    serde_json::from_str(event.json().get()).unwrap_or_default()
                }
                TimelineEventKind::Decrypted(dec) => {
                    serde_json::from_str(dec.event.json().get()).unwrap_or_default()
                }
                TimelineEventKind::UnableToDecrypt { event, .. } => {
                    serde_json::from_str(event.json().get()).unwrap_or_default()
                }
            };

            // Skip events we could not parse (e.g. unknown timeline kinds).
            let ts_ms = match raw["origin_server_ts"].as_u64() {
                Some(t) => t,
                None => continue,
            };

            // Event is within the retention window — leave it alone.
            if ts_ms >= older_than_ms {
                continue;
            }

            // Only redact user message events (plaintext or E2EE); never
            // touch room state events or other non-message timeline entries.
            let ev_type = raw["type"].as_str().unwrap_or("");
            if ev_type != "m.room.message" && ev_type != "m.room.encrypted" {
                continue;
            }

            let event_id_str = match raw["event_id"].as_str() {
                Some(id) => id,
                None => continue,
            };
            let event_id: OwnedEventId = match event_id_str.try_into() {
                Ok(id) => id,
                Err(_) => continue,
            };

            match room.redact(&event_id, None, None).await {
                Ok(_) => {
                    redacted += 1;
                    eprintln!("[p43::matrix] redacted {event_id_str}");
                }
                Err(e) => {
                    eprintln!("[p43::matrix] warning: could not redact {event_id_str}: {e}");
                }
            }
        }

        // Backward pagination delivers newest-first.  A page full of newer
        // events does NOT mean there are no old ones — keep going until the
        // server signals the beginning of the timeline (end == None).
        match page.end {
            None => break,
            Some(t) => from = Some(t),
        }
    }

    eprintln!("[p43::matrix] purge complete: {page_num} page(s), {total_seen} event(s) examined");

    Ok(redacted)
}
