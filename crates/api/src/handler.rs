use control::Grant;
use crypto::{Ids, Sha256};
use http::{Framing, Request, Response, Status};
use intake::{
    Denied, Envelope, Failure, Fault, Origin, Required, Reserved, Submission, data_hold,
    message_limit,
};
use sched::{Begun, Draft, Node, Refusal, Ticket, Transport, domain_of};
use smtp::{Decoder, Fault as LineFault};

use crate::json;
use crate::mime;
use crate::problem::Problem;
use crate::send;
use crate::server::{Context, Route, Stop};

const SLACK: u64 = 64 * 1024;
const AHEAD: usize = 64 * 1024;
const KEY: usize = 255;
const PER_BYTE: usize = 40;
const PER_VALUE: usize = 320;

pub(crate) enum Answer {
    Accepted(String),
    Replayed(String),
}

pub(crate) trait Source {
    fn start(&mut self, request: &Request, max: u64) -> Result<(), Stop>;
    async fn next(&mut self) -> Result<Option<Vec<u8>>, Stop>;
    fn secure(&self) -> bool;
}

pub(crate) struct Handler<'a, T, S> {
    pub(crate) context: &'a Context<T>,
    pub(crate) source: &'a mut S,
    pub(crate) grant: Grant,
    pub(crate) shard: u16,
}

impl<T: Transport + 'static, S: Source> Handler<'_, T, S> {
    pub(crate) async fn run(
        &mut self,
        route: Route,
        request: &Request,
        id: &str,
    ) -> Result<Response, Stop> {
        let answer = match route {
            Route::Messages => self.send(request).await?,
            Route::Raw => self.raw(request).await?,
            Route::Hooks => return crate::hooks::handle(self, request, id).await,
            Route::Status => {
                return crate::message::read(self.context, self.grant, request, id).await;
            }
            Route::Events | Route::Search | Route::Health | Route::Other => {
                return Err(Problem::not_found().into());
            }
        };
        Ok(match answer {
            Answer::Accepted(message) => accepted(id, &message),
            Answer::Replayed(message) => {
                let response = accepted(id, &message);
                let fallback = response.clone();
                response
                    .header("Idempotent-Replayed", "true")
                    .unwrap_or(fallback)
            }
        })
    }

    async fn begin(&self, request: &Request, fields: &[&[u8]]) -> Result<Begin, Stop> {
        let Some(key) = key(request)? else {
            return Ok(Begin::Fresh(None));
        };
        let node = &self.context.node;
        let tenant = self.grant.tenant;
        let digest = node
            .requests()
            .digest(tenant, &canonical(fields))
            .await
            .map_err(refusal)?;
        match node.begin(tenant, key, digest).await {
            Ok(Begun::Fresh(ticket)) => Ok(Begin::Fresh(Some(ticket))),
            Ok(Begun::Replay(ids)) => {
                let id = ids.first().ok_or_else(Problem::unavailable)?;
                Ok(Begin::Replay(opaque(node, &id.bytes())?))
            }
            Err(Refusal::Conflict) => Err(Problem::idempotency_conflict().into()),
            Err(other) => Err(refusal(other).into()),
        }
    }

    async fn send(&mut self, request: &Request) -> Result<Answer, Stop> {
        let json = request
            .headers
            .get("content-type")
            .is_some_and(|value| media(value) == "application/json");
        if !json {
            return Err(Problem::media_type().into());
        }
        let node = &self.context.node;
        let limit = message_limit(node);
        let max = self
            .context
            .config
            .max_body
            .unwrap_or(limit / 3 * 4 + SLACK);
        let declared = match request.body {
            Framing::Length(n) => n,
            Framing::None | Framing::Chunked => 0,
        };
        if declared > max {
            return Err(Problem::framing(Status::TOO_LARGE).into());
        }
        let declared = usize::try_from(declared).unwrap_or(usize::MAX);
        let recipients = node.spool().limits().recipients as usize;
        let base = data_hold(node);
        let need = |body: usize| {
            let values = body
                .saturating_mul(PER_BYTE)
                .min(send::values(recipients).saturating_mul(PER_VALUE));
            base.saturating_add(values).saturating_add(body)
        };
        let ahead = |body: usize| declared.min(body.saturating_add(AHEAD)).max(body);
        self.sized(need(declared), declared)?;
        if declared > AHEAD {
            let guard = &self.context.guard;
            guard
                .room(self.grant.tenant, need(declared))
                .map_err(|reason| denied(reason).close())?;
        }
        let mut hold = self
            .context
            .guard
            .reserve(Some(self.grant.tenant), need(ahead(0)))
            .map_err(|reason| denied(reason).close())?;
        self.source.start(request, max)?;
        let mut body = Vec::new();
        while let Some(bytes) = self.source.next().await? {
            let size = body.len() + bytes.len();
            self.sized(need(size), size)?;
            hold.resize(need(ahead(size)))
                .map_err(|reason| denied(reason).close())?;
            body.extend_from_slice(&bytes);
        }
        let hash = crypto::sha256(&body);
        let kept = (hold, need(body.len()), body.len());
        let send = send::parse(body, recipients, limit)?;
        let fields: [&[u8]; 3] = [b"POST /v1/messages", b"application/json", &hash];
        let ticket = match self.begin(request, &fields).await? {
            Begin::Replay(id) => return Ok(Answer::Replayed(id)),
            Begin::Fresh(ticket) => ticket,
        };
        self.submit(send, limit, ticket, kept)
            .await
            .map(Answer::Accepted)
    }

    fn sized(&self, need: usize, body: usize) -> Result<(), Problem> {
        let guard = &self.context.guard;
        let small = body <= AHEAD || need <= guard.largest();
        if small && need.saturating_add(body) <= guard.limits().budget {
            return Ok(());
        }
        Err(Problem::too_large().close())
    }

    async fn submit(
        &mut self,
        send: send::Send,
        limit: u64,
        ticket: Option<Ticket>,
        (mut hold, need, body): (Reserved, usize, usize),
    ) -> Result<String, Stop> {
        let node = &self.context.node;
        let mut draft = self.draft(&send.sender, &send.recipients).await?;
        let mut submission = self.open(&mut draft).await?;
        if let Some(ticket) = ticket {
            submission.once(ticket);
        }
        let boundary = format!("=_{}", submission.id());
        let size = mime::size(&send.message, &boundary).map_err(mime_fault)?;
        if size as u64 > limit {
            return Err(Problem::too_large().into());
        }
        if need.saturating_add(size) > self.context.guard.limits().budget {
            return Err(Problem::too_large().into());
        }
        hold.finish(need - body + size).map_err(denied)?;
        let built = mime::build(&send.message, &boundary, size).map_err(mime_fault)?;
        drop(send.message);
        for piece in built.chunks(smtp::CHUNK) {
            submission
                .push(node, self.grant, piece)
                .await
                .map_err(failure)?;
        }
        drop(built);
        let envelope = (send.sender, send.recipients, send.require_tls);
        self.seal(submission, draft, envelope).await
    }

    async fn raw(&mut self, request: &Request) -> Result<Answer, Stop> {
        let rfc822 = request
            .headers
            .get("content-type")
            .is_some_and(|value| media(value) == "message/rfc822");
        if !rfc822 {
            return Err(Problem::media_type().into());
        }
        let node = &self.context.node;
        let limit = message_limit(node);
        let recipients = node.spool().limits().recipients as usize;
        let raw = send::envelope(&request.headers, recipients)?;
        let mut draft = self.draft(&raw.sender, &raw.recipients).await?;
        let tenant = Some(self.grant.tenant);
        let guard = &self.context.guard;
        let _hold = guard
            .reserve(tenant, data_hold(node))
            .map_err(|reason| denied(reason).close())?;
        let mut submission = self.open(&mut draft).await?;
        self.source.start(request, limit)?;
        let mut lines = Decoder::chunks(limit);
        let mut out = Vec::new();
        let mut hash = Sha256::new();
        while let Some(bytes) = self.source.next().await? {
            hash.update(&bytes);
            lines.feed(&bytes, &mut out);
            line_fault(&lines)?;
            submission
                .push(&self.context.node, self.grant, &out)
                .await
                .map_err(failure)?;
            out.clear();
        }
        lines.finish(&mut out);
        line_fault(&lines)?;
        submission
            .push(&self.context.node, self.grant, &out)
            .await
            .map_err(failure)?;
        let hash = hash.finish();
        let joined = raw.recipients.join(",");
        let tls: &[u8] = if raw.require_tls { b"1" } else { b"0" };
        let fields: [&[u8]; 6] = [
            b"POST /v1/messages/raw",
            b"message/rfc822",
            raw.sender.as_bytes(),
            joined.as_bytes(),
            tls,
            &hash,
        ];
        match self.begin(request, &fields).await? {
            Begin::Replay(id) => return Ok(Answer::Replayed(id)),
            Begin::Fresh(Some(ticket)) => submission.once(ticket),
            Begin::Fresh(None) => {}
        }
        let envelope = (raw.sender, raw.recipients, raw.require_tls);
        self.seal(submission, draft, envelope)
            .await
            .map(Answer::Accepted)
    }

    async fn draft(&mut self, sender: &str, recipients: &[String]) -> Result<Draft, Stop> {
        let node = &self.context.node;
        let grant = self.grant;
        let domain = domain_of(sender).ok_or_else(|| Problem::bad_address("envelope_from"))?;
        if node.table().sender(grant.tenant, &domain).is_none() {
            return Err(Problem::sender().into());
        }
        let mut draft = node
            .draft(grant.tenant, Some(grant.pool))
            .map_err(refusal)?;
        if draft.generation() != grant.generation {
            return Err(Problem::suspended().into());
        }
        let addresses: Vec<&str> = recipients.iter().map(String::as_str).collect();
        let results = node.recipients(&mut draft, &addresses).await;
        let mut refused = Vec::new();
        for (address, result) in addresses.iter().zip(results) {
            match result {
                Ok(_) => {}
                Err(Refusal::Address) => refused.push(((*address).to_owned(), "bad_address")),
                Err(Refusal::Suppressed) => refused.push(((*address).to_owned(), "suppressed")),
                Err(other) => return Err(refusal(other).into()),
            }
        }
        if !refused.is_empty() {
            return Err(Problem::refused(refused).into());
        }
        Ok(draft)
    }

    async fn open(&mut self, draft: &mut Draft) -> Result<Submission, Stop> {
        let node = &self.context.node;
        Ok(Submission::open(node, draft, self.shard)
            .await
            .map_err(failure)?)
    }

    async fn seal(
        &mut self,
        submission: Submission,
        draft: Draft,
        (sender, recipients, require_tls): (String, Vec<String>, bool),
    ) -> Result<String, Stop> {
        let with = if self.source.secure() {
            "HTTPS"
        } else {
            "HTTP"
        };
        let origin = Origin {
            node: &self.context.config.name,
            with,
            lifetime: self.context.config.lifetime,
        };
        let envelope = Envelope {
            sender,
            required: Required::new(false, require_tls),
            ..Envelope::default()
        };
        let node = &self.context.node;
        Ok(submission
            .finish(node, self.grant, &origin, draft, envelope, &recipients)
            .await
            .map_err(failure)?)
    }
}

enum Begin {
    Fresh(Option<Ticket>),
    Replay(String),
}

pub(crate) fn key(request: &Request) -> Result<Option<&[u8]>, Problem> {
    let bad = || Problem::bad_request("`Idempotency-Key` must be 1 to 255 printable ASCII octets");
    match request.headers.count("idempotency-key") {
        0 => Ok(None),
        1 => {
            let key = request.headers.get("idempotency-key").ok_or_else(bad)?;
            let printable = key.iter().all(|&b| (0x20..0x7f).contains(&b));
            if key.is_empty() || key.len() > KEY || !printable {
                return Err(bad());
            }
            Ok(Some(key))
        }
        _ => Err(bad()),
    }
}

fn canonical(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        let length = u32::try_from(field.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn opaque<T: Transport + 'static>(node: &Node<T>, id: &[u8; 16]) -> Result<String, Problem> {
    let ids = node.ids().ok_or_else(Problem::unavailable)?;
    let ids = Ids::new(&ids).map_err(|_| Problem::unavailable())?;
    Ok(ids.encode(id))
}

pub(crate) fn chunk<T: Transport + 'static>(node: &Node<T>) -> u64 {
    let spool = node.spool();
    spool.stream_chunk().max(spool.limits().inline) as u64
}

fn accepted(request: &str, message: &str) -> Response {
    let mut out = String::from("{\"id\":");
    json::string(message, &mut out);
    out.push('}');
    ok(request, out)
}

pub(crate) fn ok(request: &str, body: String) -> Response {
    Response::new(Status::OK)
        .header("Request-Id", request)
        .and_then(|r| r.body("application/json", body.into_bytes()))
        .unwrap_or_else(|_| Response::new(Status::INTERNAL))
}

fn line_fault(lines: &Decoder) -> Result<(), Problem> {
    match lines.fault() {
        None => Ok(()),
        Some(LineFault::Size) => Err(Problem::too_large()),
        Some(LineFault::Cr(_)) => Err(Problem::bad_message("bare CR in the message")),
        Some(LineFault::Nul(_)) => Err(Problem::bad_message("NUL in the message")),
        Some(LineFault::Long(_)) => Err(Problem::bad_message("line longer than 998 octets")),
    }
}

pub(crate) fn media(value: &[u8]) -> String {
    let end = value.iter().position(|&b| b == b';').unwrap_or(value.len());
    String::from_utf8_lossy(value[..end].trim_ascii()).to_ascii_lowercase()
}

pub(crate) fn denied(reason: Denied) -> Problem {
    match reason {
        Denied::Full => Problem::unavailable(),
        Denied::Share => Problem::rate_limited(),
    }
}

pub(crate) fn refusal(refusal: Refusal) -> Problem {
    match refusal {
        Refusal::Tenant => Problem::suspended(),
        Refusal::Pool => Problem::pool(),
        Refusal::Recipients => Problem::too_many_recipients(),
        Refusal::Address => Problem::bad_address("to"),
        Refusal::Suppressed => Problem::refused(Vec::new()),
        Refusal::Busy => Problem::rate_limited(),
        Refusal::Conflict
        | Refusal::Full
        | Refusal::Message
        | Refusal::Keys
        | Refusal::Signer
        | Refusal::Failed => Problem::unavailable(),
    }
}

fn failure(failure: Failure) -> Problem {
    match failure {
        Failure::Header(Fault::TooLarge) | Failure::TooBig => Problem::too_large(),
        Failure::Header(Fault::Signer) | Failure::Temporary => Problem::unavailable(),
        Failure::Header(_) => Problem::bad_header(),
        Failure::FromDomain | Failure::NoKey => Problem::sender(),
        Failure::Refused(r) => refusal(r),
    }
}

fn mime_fault(fault: mime::Fault) -> Problem {
    match fault {
        mime::Fault::Address => Problem::bad_address("from"),
        mime::Fault::Header => Problem::bad_header(),
        mime::Fault::ContentType => Problem::bad_message("`attachments.content_type` not accepted"),
        mime::Fault::ContentId => Problem::bad_message("`attachments.content_id` not accepted"),
        mime::Fault::Filename => Problem::bad_message("`attachments.filename` not accepted"),
        mime::Fault::Body => Problem::bad_message("message body not accepted"),
    }
}
