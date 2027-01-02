//! Whether the state of a block is gone from every node behind the endpoint, or one node only failed
//! to say that it has it.
//!
//! A gateway or load balancer may pass a read to a node that has dropped the state while another one
//! has it. Taking that for an answer would leave prices and balances out of an analysis. So a block
//! only counts as pruned after a [survey](ErpcClient::survey), and a later sign of the opposite
//! withdraws that, see [`ErpcClient::newest_pruned_since`].

use core::hash::{BuildHasher, Hasher};
use core::time::Duration;
use std::collections::BTreeMap;
use std::hash::RandomState;

use alloy_json_rpc::{Id, Request, ResponsePacket, ResponsePayload};
use alloy_primitives::{Address, U256};
use alloy_transport::TransportError;
use alloy_transport_http::reqwest;
use futures_util::stream::{FuturesUnordered, StreamExt};
use hpm_domain::Chain;
use tokio::sync::Mutex;
use tokio::time::Instant;
use url::Url;

use crate::client::{CHAIN_SLOT_COUNT, ErpcClient, chain_slot};
use crate::guard::build_strict_erpc_http_client_with_timeouts;
use crate::retry::FailedAttempt;
use crate::transport::{ask_once, do_all_nodes_answer};
use crate::types::{
    LEFT_OUT_BY_MISTAKE, MAY_HAVE_STATE, RpcError, SnapshotHeader, WAS_READ_BEFORE,
};

const METHOD: &str = "eth_getBalance";
/// Questions in a survey. If one in five replies of a load balancer comes from a node with the state,
/// all of them miss it in 1 of 87 surveys.
///
/// eRPC 0.5.0 leaves a node that refuses state reads out of its replies for up to half a minute. It
/// still passes one in ten requests on to such a node and then names it in a header, so 20 requests
/// miss it in about 1 of 8 surveys, or fewer if there are several such nodes.
const QUESTIONS: u64 = 20;
/// As above, once a survey found a node with the state although another node lacked it, or once a
/// question got no reply. If one in five replies comes from a node with the state, fewer than 1 of
/// 600,000 surveys miss it.
const QUESTIONS_IF_MIXED: u64 = 60;
/// As above, once more than [`MAX_LOST_REPLIES`] questions got no reply.
const QUESTIONS_IF_LOSSY: u64 = 120;
/// The rate limits in the shipped gateway configuration allow this, although eRPC asks a node twice.
/// A few that wait longer than [`PATIENCE`] come on top.
const QUESTIONS_AT_ONCE: usize = 4;
/// Wait before a question is repeated. It doubles up to [`MAX_WAIT`].
const FIRST_WAIT: Duration = Duration::from_millis(200);
const MAX_WAIT: Duration = Duration::from_secs(1);
/// Then the survey ends, since the read that needs it may work again by now.
const MAX_ATTEMPTS: u32 = 4;
/// A question without a reply is given up after this time. Otherwise one lost reply would use up the
/// time of the read that needs the survey.
const REPLY_TIME: Duration = Duration::from_secs(9);
/// If nothing came back for this long, or for twice the time of the slowest reply, a survey asks the
/// questions that replace lost ones while it still waits. Otherwise the waits for two lost replies
/// add up to most of the time of the read that needs the survey.
const PATIENCE: Duration = Duration::from_secs(2);
/// More questions than this without a reply, of [`QUESTIONS_IF_MIXED`], may have gone to a slow node
/// that has the state. A line that loses one in a hundred replies loses more in 1 of 45 surveys.
const MAX_LOST_REPLIES: u32 = 2;
/// As above, of [`QUESTIONS_IF_LOSSY`]: in 1 of 700 surveys. No more than two are then missing in the
/// first or in the second half, so one of the halves would have been enough as a survey of its own.
const MAX_LOST_REPLIES_IF_LOSSY: u32 = 5;
/// A survey may take this much longer than the time of the read that needs it. Its answers would be
/// lost otherwise, although the nodes do reply. A survey of [`QUESTIONS_IF_MIXED`] takes 21 s if each
/// reply takes 1.4 s.
pub(crate) const SURVEY_OVERTIME: Duration = Duration::from_secs(10);
/// With fewer answers than this, a survey starts again once a read waits for the state of a newer
/// block. That one settles the older block as well, while the other way round takes a second survey.
const ANSWERS_WORTH_KEEPING: u64 = QUESTIONS / 2;
/// A read lets this many surveys of newer blocks go first. A node with slow replies would otherwise
/// keep it waiting for as long as reads of newer blocks arrive.
const MAX_NEWER_FIRST: u32 = 2;
/// How long reads take the word of a survey that found a node with the state. They only have to reach
/// that node then. Otherwise each repeat of each read could need another survey.
const FOUND_VALID_FOR: Duration = Duration::from_secs(5);
/// How long a confirmed lack of state counts. A gateway may be given another node later.
const PRUNED_VALID_FOR: Duration = Duration::from_secs(60);
/// A state that was read less than this ago cannot be pruned by now. That is only wrong for a node
/// that dropped it just then, and part of the values of that block are missing in that case.
const STATE_LASTS: Duration = Duration::from_secs(60);
/// How long a state that was read contradicts a node that lacks it. The node that had it may be gone
/// for good.
const READ_VALID_FOR: Duration = Duration::from_mins(10);
/// How long a node that gave no answer is missed: as long as an analysis may take.
const SILENCE_VALID_FOR: Duration = Duration::from_hours(1);
/// As above, once eRPC finds that all nodes answer. It took up to a quarter of a minute to ask a node
/// again that was back.
const RETURN_TAKES: Duration = Duration::from_secs(60);
/// A failed health check is repeated, since one lost reply also fails it.
const HEALTH_REPEATS: u32 = 2;
const HEALTH_REPEAT_WAIT: Duration = Duration::from_millis(300);

/// eRPC named a node that gave no answer while others lacked the state.
#[derive(Clone, Copy)]
struct Silence {
    /// How many nodes have to lack the state before it counts as pruned: those that did, and the
    /// silent ones.
    nodes: u32,
    seen: Instant,
}

/// What answers at the endpoint, as far as a survey told.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Endpoint {
    #[default]
    Unknown,
    /// Replies do not tell how many nodes were asked: one node, or a plain load balancer.
    Plain,
    /// eRPC, which found that this many nodes lack the state. It may answer other reads of that
    /// state from its cache.
    Gateway(u32),
}

/// A state that was read, and when.
#[derive(Clone, Copy)]
struct StateRead {
    block_timestamp: u64,
    seen: Instant,
}

impl StateRead {
    fn is_recent(self) -> bool {
        self.seen.elapsed() < READ_VALID_FOR
    }

    /// Timestamp of the oldest block that a node still has if it had this one when it was read. A
    /// full node drops one old state per new block.
    fn oldest_kept(self) -> u64 {
        let dropped = self.seen.elapsed().saturating_sub(STATE_LASTS);
        self.block_timestamp.saturating_add(dropped.as_secs())
    }
}

/// What is known about pruning on one chain.
#[derive(Default)]
struct Findings {
    endpoint: Endpoint,
    /// Some nodes have a state that others lack, or a question got no reply.
    is_mixed: bool,
    /// Block whose state a survey found on a node, and when.
    found: Option<(u64, Instant)>,
    oldest_read: Option<StateRead>,
    /// Blocks whose state a read needs that a node lacked, and since when. May hold some without such
    /// a read by now.
    wanted: BTreeMap<u64, (SnapshotHeader, Instant)>,
    /// Newest block whose state all nodes lack, and when the survey that found this began.
    confirmed: Option<(u64, Instant)>,
    /// Blocks that callers were told are pruned, each with the number of that verdict. Holds only
    /// those without a later verdict about the same or a newer block.
    told: BTreeMap<u64, (u64, SnapshotHeader)>,
    /// Contracts that no node can read, each with the number of that verdict.
    unreadable: BTreeMap<Address, u64>,
    /// Number of the last verdict.
    last: u64,
    /// The newest blocks with a verdict that turned out to be wrong or doubtful, each with the number
    /// of the last verdict that was withdrawn with it.
    withdrawn: BTreeMap<u64, u64>,
}

impl Findings {
    fn is_confirmed(&self, block: u64) -> bool {
        // Nodes drop old state first, so one that lacks a block lacks all older ones.
        self.confirmed
            .is_some_and(|(to, seen)| block <= to && seen.elapsed() < PRUNED_VALID_FOR)
    }

    /// Whether a single node cannot lack the state of `header`, given what it answered before.
    fn is_refuted(&self, header: &SnapshotHeader) -> bool {
        self.endpoint == Endpoint::Plain
            && self
                .oldest_read
                .is_some_and(|read| read.is_recent() && header.timestamp >= read.oldest_kept())
    }

    /// Whether a survey just found a node that has the state of `block`.
    fn is_found(&self, block: u64) -> bool {
        self.found
            .is_some_and(|(from, seen)| block >= from && seen.elapsed() < FOUND_VALID_FOR)
    }

    /// The newest block that a read waits for and that no verdict settles.
    fn newest_wanted(&mut self) -> Option<SnapshotHeader> {
        while let Some((_, &(header, since))) = self.wanted.last_key_value() {
            let block = header.block_number;
            let is_settled = self.is_refuted(&header) || self.is_found(block);
            if !is_settled && !self.is_confirmed(block) && since.elapsed() < PRUNED_VALID_FOR {
                return Some(header);
            }
            let _ = self.wanted.pop_last();
        }
        None
    }

    fn confirm(&mut self, block: u64, began: Instant) {
        if self.confirmed.is_none_or(|(to, _)| to <= block) || !self.is_confirmed(block) {
            self.confirmed = Some((block, began));
        }
    }

    fn tell(&mut self, header: &SnapshotHeader) {
        self.last = self.last.saturating_add(1);
        let newer = self.told.split_off(&header.block_number);
        self.told = newer;
        self.told.insert(header.block_number, (self.last, *header));
    }

    /// Takes back every verdict about `from` and newer blocks.
    fn withdraw(&mut self, from: u64) {
        let wrong = self.told.split_off(&from);
        let last = wrong.values().map(|&(verdict, _)| verdict).max();
        if let (Some(last), Some((&newest, _))) = (last, wrong.last_key_value()) {
            self.withdrawn
                .retain(|&block, &mut verdict| block > newest || verdict > last);
            let _ = self.withdrawn.insert(newest, last);
        }
        if self.confirmed.is_some_and(|(to, _)| to >= from) {
            self.confirmed = None;
        }
    }
}

/// The verdicts about pruned states and unreadable contracts that an [`ErpcClient`] had given at some
/// time.
#[derive(Clone, Copy, Debug)]
pub struct PruningMark(u64);

#[derive(Default)]
pub(crate) struct Pruning {
    findings: scc::HashMap<Chain, Findings>,
    silent: scc::HashMap<Chain, Silence>,
    /// Held during a survey, so that concurrent reads share one.
    surveys: [Mutex<()>; CHAIN_SLOT_COUNT],
}

impl Pruning {
    /// Remembers that the state of `header` was read.
    pub(crate) async fn note_state(&self, header: &SnapshotHeader) {
        let mut found = self.findings.entry_async(header.chain).await.or_default();
        let is_older =
            |read: StateRead| !read.is_recent() || header.timestamp <= read.oldest_kept();
        if found.oldest_read.is_none_or(is_older) {
            found.oldest_read = Some(StateRead {
                block_timestamp: header.timestamp,
                seen: Instant::now(),
            });
        }
        // The cache of a gateway proves nothing about its nodes.
        if found.endpoint == Endpoint::Plain {
            found.withdraw(header.block_number);
        }
    }

    /// Remembers that at least one of `nodes` nodes gave no answer. eRPC stops asking a node some
    /// seconds after it began to fail, and from then on reports that all of its nodes lack the state.
    /// Nobody can tell whether the missing node has it, so reads fail until the node is back.
    pub(crate) async fn note_silence(&self, chain: Chain, nodes: u32) {
        let mut noted = self.silent.entry_async(chain).await.or_insert(Silence {
            nodes: 0,
            seen: Instant::now(),
        });
        let before = if noted.seen.elapsed() < SILENCE_VALID_FOR {
            noted.nodes
        } else {
            0
        };
        *noted = Silence {
            nodes: before.max(nodes),
            seen: Instant::now(),
        };
        drop(noted);
        let mut found = self.findings.entry_async(chain).await.or_default();
        found.confirmed = None;
        // Otherwise all nodes had said that they lack the state.
        if !matches!(found.endpoint, Endpoint::Gateway(lacking) if lacking >= nodes) {
            found.withdraw(0);
        }
    }

    /// Remembers that callers were told that no node runs a call to `contract`.
    pub(crate) async fn note_unreadable(&self, chain: Chain, contract: Address) {
        let mut found = self.findings.entry_async(chain).await.or_default();
        found.last = found.last.saturating_add(1);
        let last = found.last;
        let _ = found.unreadable.insert(contract, last);
    }

    /// Whether a node that was silent less than `valid_for` ago is not among the `lacking` ones.
    async fn misses_a_node(&self, chain: Chain, lacking: u32, valid_for: Duration) -> bool {
        // Forgotten once the node is back and lacks the state as well.
        let is_over =
            |noted: &mut Silence| noted.nodes <= lacking || noted.seen.elapsed() >= valid_for;
        let _ = self.silent.remove_if_async(&chain, is_over).await;
        self.silent.contains_async(&chain).await
    }

    async fn want(&self, header: &SnapshotHeader) {
        let mut found = self.findings.entry_async(header.chain).await.or_default();
        let wanted = (*header, Instant::now());
        let _ = found.wanted.insert(header.block_number, wanted);
    }

    /// The newest block that a read waits for, if it is newer than `header`.
    async fn newer_wanted(&self, header: &SnapshotHeader) -> Option<SnapshotHeader> {
        let mut found = self.findings.get_async(&header.chain).await?;
        let newest = found.newest_wanted();
        newest.filter(|newest| newest.block_number > header.block_number)
    }

    /// Whether a survey just found a node with a state that another node lacked.
    pub(crate) async fn was_state_found(&self, chain: Chain) -> bool {
        let was_found = |_: &Chain, found: &Findings| found.is_found(u64::MAX);
        self.findings.read_async(&chain, was_found).await == Some(true)
    }

    /// The verdict about `header` if it needs no survey.
    async fn known_verdict(&self, header: &SnapshotHeader) -> Option<bool> {
        let mut found = self.findings.get_async(&header.chain).await?;
        if found.is_refuted(header) || found.is_found(header.block_number) {
            return Some(false);
        }
        found.is_confirmed(header.block_number).then(|| {
            found.tell(header);
            true
        })
    }
}

/// How a node, or a gateway for all of its nodes, replied to one question of a survey.
enum Reply {
    HasState,
    /// Some lack the state and none is known to have it.
    Lacks(Option<Nodes>),
    /// None replied, nor did the endpoint.
    NoAnswer,
    /// Nothing came back in [`REPLY_TIME`].
    Lost,
}

/// Counts in a reply by a gateway.
#[derive(Clone, Copy)]
struct Nodes {
    lacking: u32,
    /// Those and the ones that gave no answer.
    asked: u32,
}

/// Why a state does not count as pruned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Doubt {
    /// A node has the state, or is silent and may have it.
    MayExist,
    /// The endpoint did not answer.
    NoAnswer,
    /// Open, because a read waits for the state of a newer block.
    Postponed,
}

/// What needs a survey.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Purpose {
    /// Any of the waiting reads.
    Reads,
    /// Only the block that is asked about.
    OneBlock,
}

impl ErpcClient {
    /// Whether every node behind the endpoint lacks the state of `header`, after one of them said so.
    pub(crate) async fn is_state_pruned(&self, header: &SnapshotHeader) -> bool {
        let chain = header.chain;
        let pruning = &self.evidence().pruning;
        if let Some(verdict) = pruning.known_verdict(header).await {
            return verdict;
        }
        let Some(turn) = pruning.surveys.get(chain_slot(chain)) else {
            return false;
        };
        pruning.want(header).await;
        let _turn = turn.lock().await;
        let mut newer_first: u32 = 0;
        loop {
            // Another survey may have settled it meanwhile.
            if let Some(verdict) = pruning.known_verdict(header).await {
                return verdict;
            }
            // Nodes drop old state first, so the newest block settles the others if it is pruned.
            let (newer, purpose) = if newer_first < MAX_NEWER_FIRST {
                (pruning.newer_wanted(header).await, Purpose::Reads)
            } else {
                (None, Purpose::OneBlock)
            };
            newer_first = newer_first.saturating_add(1);
            let asked = newer.unwrap_or(*header);
            let began = Instant::now();
            let verdict = self.do_all_nodes_lack(&asked, purpose).await;
            let mut found = pruning.findings.entry_async(chain).await.or_default();
            match verdict {
                Ok(endpoint) => {
                    found.endpoint = endpoint;
                    if !found.is_refuted(&asked) {
                        found.confirm(asked.block_number, began);
                    }
                }
                Err(Doubt::Postponed) => continue,
                // A node has the state of the newer block, but perhaps not this one.
                Err(Doubt::MayExist) if newer.is_some() && found.is_found(asked.block_number) => {}
                Err(_) => return false,
            }
            drop(found);
            if newer.is_none() {
                return pruning.known_verdict(header).await == Some(true);
            }
        }
    }

    /// Why the state of `header` does not count as pruned, for the error of a read that needs it.
    pub(crate) async fn doubt_about(&self, header: &SnapshotHeader) -> &'static str {
        let findings = &self.evidence().pruning.findings;
        let is_refuted = |_: &Chain, found: &Findings| found.is_refuted(header);
        match findings.read_async(&header.chain, is_refuted).await {
            Some(true) => WAS_READ_BEFORE,
            _ => MAY_HAVE_STATE,
        }
    }

    /// What the endpoint is, if all of its nodes lack the state of `header`.
    async fn do_all_nodes_lack(
        &self,
        header: &SnapshotHeader,
        purpose: Purpose,
    ) -> Result<Endpoint, Doubt> {
        let chain = header.chain;
        let config = self.config();
        let url = config.endpoints().get(&chain).ok_or(Doubt::MayExist)?;
        let (connect, request) = (config.connect_timeout(), config.request_timeout());
        let http = build_strict_erpc_http_client_with_timeouts(connect, request)
            .map_err(|_| Doubt::MayExist)?;
        let Some(lacking) = self.survey(&http, url, header, purpose).await? else {
            return Ok(Endpoint::Plain);
        };
        let pruning = &self.evidence().pruning;
        // A client that did not see a node fail takes the state as pruned for some seconds after that
        // node is back.
        let valid_for = match health(&http, url).await {
            Some(true) => RETURN_TAKES,
            Some(false) => {
                pruning.note_silence(chain, lacking.saturating_add(1)).await;
                return Err(Doubt::MayExist);
            }
            None => SILENCE_VALID_FOR,
        };
        if pruning.misses_a_node(chain, lacking, valid_for).await {
            return Err(Doubt::MayExist);
        }
        Ok(Endpoint::Gateway(lacking))
    }

    /// Asks for the balances of [`QUESTIONS`] or more accounts at `header`. Returns how many nodes
    /// lack its state, if the endpoint tells. Fails if one has it or never gave an answer. Waits for
    /// every question, since a slow node may have the state.
    ///
    /// A gateway may hold back single requests to a node because of its rate limits. The node then
    /// answers other questions.
    ///
    /// The accounts are random, since eRPC sends equal requests only once and caches results.
    ///
    /// eRPC reports how each of its nodes replied, but not for methods that need a consensus, such
    /// as `eth_call`. `eth_getBalance` usually needs none. It returns a balance if any node has the
    /// state, and otherwise tells whether a node stayed silent.
    async fn survey(
        &self,
        http: &reqwest::Client,
        url: &Url,
        header: &SnapshotHeader,
        purpose: Purpose,
    ) -> Result<Option<u32>, Doubt> {
        let pruning = &self.evidence().pruning;
        let findings = &pruning.findings;
        let is_mixed = findings
            .read_async(&header.chain, |_, found| found.is_mixed)
            .await;
        let mut goal = if is_mixed == Some(true) {
            QUESTIONS_IF_MIXED
        } else {
            QUESTIONS
        };
        let first = RandomState::new().build_hasher().finish();
        let question = async |number: u64| {
            let account = first.wrapping_add(number).to_be_bytes();
            let began = Instant::now();
            let reply = ask(http, url, header, Address::left_padding_from(&account)).await;
            (reply, began.elapsed())
        };
        let mut answers: u64 = 0;
        let mut lacking = None;
        let mut asked = 0;
        let mut lost: u32 = 0;
        let mut next = 0;
        let mut late: usize = 0;
        let mut patience = PATIENCE;
        let mut open = FuturesUnordered::new();
        loop {
            while next < goal && open.len() < QUESTIONS_AT_ONCE.saturating_add(late) {
                open.push(question(next));
                next = next.saturating_add(1);
            }
            let Ok(reply) = tokio::time::timeout(patience, open.next()).await else {
                // If all of them wait, the nodes are slow, and more questions would not help.
                if open.len() < QUESTIONS_AT_ONCE.saturating_add(late) {
                    let waiting = u32::try_from(open.len()).unwrap_or(u32::MAX);
                    late = open.len().min(QUESTIONS_AT_ONCE);
                    goal = goal.max(questions_needed(lost.saturating_add(waiting)));
                }
                continue;
            };
            let Some((reply, took)) = reply else {
                break;
            };
            match reply {
                Reply::HasState => {
                    pruning.note_state(header).await;
                    let mut found = findings.entry_async(header.chain).await.or_default();
                    found.is_mixed = true;
                    found.found = Some((header.block_number, Instant::now()));
                    return Err(Doubt::MayExist);
                }
                Reply::NoAnswer => return Err(Doubt::NoAnswer),
                Reply::Lost => {
                    let mut found = findings.entry_async(header.chain).await.or_default();
                    found.is_mixed = true;
                    drop(found);
                    late = late.saturating_sub(1);
                    lost = lost.saturating_add(1);
                    if lost > MAX_LOST_REPLIES_IF_LOSSY {
                        return Err(Doubt::NoAnswer);
                    }
                    goal = goal.max(questions_needed(lost));
                }
                Reply::Lacks(nodes) => {
                    patience = patience.max(took.saturating_mul(2));
                    answers = answers.saturating_add(1);
                    if purpose == Purpose::Reads
                        && answers < ANSWERS_WORTH_KEEPING
                        && pruning.newer_wanted(header).await.is_some()
                    {
                        return Err(Doubt::Postponed);
                    }
                    if let Some(nodes) = nodes {
                        lacking = lacking.max(Some(nodes.lacking));
                        asked = asked.max(nodes.asked);
                    }
                }
            }
        }
        if asked > lacking.unwrap_or(0) {
            pruning.note_silence(header.chain, asked).await;
            return Err(Doubt::MayExist);
        }
        Ok(lacking)
    }

    /// For [`Self::newest_pruned_since`] and [`Self::unreadable_since`].
    pub async fn pruning_mark(&self, chain: Chain) -> PruningMark {
        let findings = &self.evidence().pruning.findings;
        let last = findings.read_async(&chain, |_, found| found.last).await;
        PruningMark(last.unwrap_or(0))
    }

    /// The contracts of which a read since `mark` was told that the node never runs a call to them,
    /// although it runs others. Their values are missing in whatever was built from these reads.
    pub async fn unreadable_since(&self, chain: Chain, mark: PruningMark) -> Vec<Address> {
        let findings = &self.evidence().pruning.findings;
        let told = |_: &Chain, found: &Findings| {
            let told = found.unreadable.iter();
            told.filter_map(|(&contract, &verdict)| (verdict > mark.0).then_some(contract))
                .collect()
        };
        findings.read_async(&chain, told).await.unwrap_or_default()
    }

    /// The newest block of those from `from_block` that reads were told is pruned since `mark`. Their
    /// values are missing in whatever was built from these reads.
    ///
    /// Asks the nodes once more in that case. Sends nothing if no state was missing.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::ReadUnanswered`] if a node had or may have such a state after all.
    pub async fn newest_pruned_since(
        &self,
        chain: Chain,
        mark: PruningMark,
        from_block: u64,
    ) -> Result<Option<u64>, RpcError> {
        let pruning = &self.evidence().pruning;
        let doubtful = || RpcError::ReadUnanswered {
            chain,
            method: METHOD,
            attempts: 1,
            detail: String::from(LEFT_OUT_BY_MISTAKE),
        };
        let newest = async || {
            let Some(found) = pruning.findings.get_async(&chain).await else {
                return Ok(None);
            };
            let mut withdrawn = found.withdrawn.range(from_block..);
            if withdrawn.any(|(_, &verdict)| verdict > mark.0) {
                return Err(doubtful());
            }
            let mut told = found.told.range(from_block..).rev();
            let newest = told.find(|&(_, &(verdict, _))| verdict > mark.0);
            Ok(newest.map(|(_, &(_, header))| header))
        };
        let Some(header) = newest().await? else {
            return Ok(None);
        };
        let asked_at = Instant::now();
        if let Some(turn) = pruning.surveys.get(chain_slot(chain)) {
            let _turn = turn.lock().await;
            // Analyses that end together share the check of the first one that waited.
            let was_checked = |_: &Chain, found: &Findings| {
                found
                    .confirmed
                    .is_some_and(|(to, began)| header.block_number <= to && began >= asked_at)
            };
            let findings = &pruning.findings;
            if findings.read_async(&chain, was_checked).await == Some(true) {
                return Ok(newest().await?.map(|header| header.block_number));
            }
            let began = Instant::now();
            let window = self.config().read_retry_window() + SURVEY_OVERTIME;
            let check = async {
                loop {
                    let found = self.do_all_nodes_lack(&header, Purpose::OneBlock).await;
                    if found != Err(Doubt::NoAnswer) {
                        return found;
                    }
                }
            };
            if !matches!(tokio::time::timeout(window, check).await, Ok(Ok(_))) {
                return Err(doubtful());
            }
            let still = newest().await?;
            if let Some(mut found) = findings.get_async(&chain).await
                && !found.is_refuted(&header)
            {
                found.confirm(header.block_number, began);
            }
            return Ok(still.map(|header| header.block_number));
        }
        Ok(Some(header.block_number))
    }
}

/// How many questions a survey needs if this many got no reply.
const fn questions_needed(lost: u32) -> u64 {
    match lost {
        0 => QUESTIONS,
        1..=MAX_LOST_REPLIES => QUESTIONS_IF_MIXED,
        _ => QUESTIONS_IF_LOSSY,
    }
}

/// Repeats the question if it gets no answer, unless the time for that is over.
///
/// The repeat may reach another node. So a node behind a plain load balancer that has the state but
/// refuses every read goes unnoticed. To count such questions as lost would fail most surveys of a
/// node that limits the rate of requests, and both look the same.
async fn ask(
    http: &reqwest::Client,
    url: &Url,
    header: &SnapshotHeader,
    account: Address,
) -> Reply {
    let mut wait = FIRST_WAIT;
    for _ in 0..MAX_ATTEMPTS {
        let params = (account, header.eip1898_block_id());
        let request = Request::new(METHOD, Id::Number(0), params).serialize();
        let (reply, asked) = match request {
            Ok(request) => {
                let Ok(reply) =
                    tokio::time::timeout(REPLY_TIME, ask_once(http, url, request)).await
                else {
                    return Reply::Lost;
                };
                reply
            }
            Err(error) => (Err(TransportError::ser_err(error)), 0),
        };
        let payload = reply.map(|packet| match packet {
            ResponsePacket::Single(response) => Some(response.payload),
            ResponsePacket::Batch(_) => None,
        });
        let error = match payload {
            Ok(Some(ResponsePayload::Success(balance)))
                if serde_json::from_str::<U256>(balance.get()).is_ok() =>
            {
                return Reply::HasState;
            }
            Ok(Some(ResponsePayload::Failure(error))) => Some(TransportError::ErrorResp(error)),
            Ok(_) => None,
            Err(error) => Some(error),
        };
        if let Some(error) = error {
            let failed = FailedAttempt::new(header.chain, METHOD, &error);
            let tally = failed.tally().filter(|tally| tally.lacking > 0);
            let nodes = tally.map(|tally| Nodes {
                lacking: tally.lacking,
                asked: tally
                    .lacking
                    .saturating_add(tally.silent)
                    .max(asked.saturating_sub(tally.settled)),
            });
            if nodes.is_some() || failed.is_missing_state() {
                return Reply::Lacks(nodes);
            }
        }
        tokio::time::sleep(wait).await;
        wait = wait.saturating_mul(2).min(MAX_WAIT);
    }
    Reply::NoAnswer
}

/// Whether all nodes of the gateway answer now, if it can tell.
async fn health(http: &reqwest::Client, url: &Url) -> Option<bool> {
    for _ in 0..HEALTH_REPEATS {
        let health = do_all_nodes_answer(http, url).await;
        if health != Some(false) {
            return health;
        }
        tokio::time::sleep(HEALTH_REPEAT_WAIT).await;
    }
    do_all_nodes_answer(http, url).await
}

#[cfg(test)]
mod tests {
    use alloy_json_rpc::ErrorPayload;
    use alloy_primitives::B256;

    use super::*;
    use crate::retry::{Divisible, FailedAttempt, RetryBudget};

    const CHAIN: Chain = Chain::Base;

    /// A block of a chain with a block per second.
    fn block(number: u64) -> SnapshotHeader {
        SnapshotHeader {
            chain: CHAIN,
            block_number: number,
            block_hash: B256::repeat_byte(1),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: number,
            base_fee_per_gas: 0,
            excess_blob_gas: None,
            prevrandao: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_node_is_missed_until_it_is_back_or_long_gone() {
        let pruning = Pruning::default();
        let misses = |lacking, valid_for| pruning.misses_a_node(CHAIN, lacking, valid_for);
        assert!(!misses(3, SILENCE_VALID_FOR).await);
        pruning.note_silence(CHAIN, 4).await;
        // Fewer nodes may be asked later.
        pruning.note_silence(CHAIN, 2).await;
        tokio::time::advance(RETURN_TAKES).await;
        assert!(misses(3, SILENCE_VALID_FOR).await);
        assert!(!misses(3, RETURN_TAKES).await);
        pruning.note_silence(CHAIN, 4).await;
        assert!(misses(3, RETURN_TAKES).await);
        assert!(!misses(4, RETURN_TAKES).await);
        pruning.note_silence(CHAIN, 4).await;
        tokio::time::advance(SILENCE_VALID_FOR).await;
        assert!(!misses(3, SILENCE_VALID_FOR).await);
    }

    /// As after a survey in which all nodes lacked the state.
    async fn confirm(pruning: &Pruning, endpoint: Endpoint, header: &SnapshotHeader) {
        let mut found = pruning.findings.entry_async(CHAIN).await.or_default();
        found.endpoint = endpoint;
        found.confirm(header.block_number, Instant::now());
        found.tell(header);
    }

    async fn withdrawn(pruning: &Pruning) -> u64 {
        let withdrawn = |_: &Chain, found: &Findings| {
            let verdicts = found.withdrawn.values();
            verdicts.max().copied().unwrap_or(0)
        };
        pruning
            .findings
            .read_async(&CHAIN, withdrawn)
            .await
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn the_newest_open_block_is_asked_about_first() {
        let pruning = Pruning::default();
        for number in [5, 9, 7] {
            pruning.want(&block(number)).await;
        }
        let pruning = &pruning;
        let newer_than = |number| async move {
            let newest = pruning.newer_wanted(&block(number)).await;
            newest.map(|header| header.block_number)
        };
        assert_eq!(newer_than(5).await, Some(9));
        assert_eq!(newer_than(9).await, None);
        // A node has the state of block 9. That says nothing about older ones.
        let mut found = pruning.findings.entry_async(CHAIN).await.or_default();
        found.found = Some((9, Instant::now()));
        drop(found);
        assert_eq!(newer_than(5).await, Some(7));
        confirm(pruning, Endpoint::Plain, &block(7)).await;
        assert_eq!(newer_than(1).await, None);
        // The read that waited for it is over.
        pruning.want(&block(20)).await;
        tokio::time::advance(PRUNED_VALID_FOR).await;
        assert_eq!(newer_than(1).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_that_had_a_state_cannot_lack_newer_ones_until_time_has_passed() {
        let pruning = Pruning::default();
        confirm(&pruning, Endpoint::Plain, &block(100)).await;
        pruning.note_state(&block(1000)).await;
        let pruning = &pruning;
        let verdict = |number| async move { pruning.known_verdict(&block(number)).await };
        assert_eq!(verdict(100).await, Some(true));
        assert_eq!(verdict(999).await, None);
        assert_eq!(verdict(1000).await, Some(false));
        assert_eq!(withdrawn(pruning).await, 0);
        // A full node drops a block per block.
        tokio::time::advance(STATE_LASTS + Duration::from_secs(100)).await;
        assert_eq!(verdict(1099).await, None);
        assert_eq!(verdict(1100).await, Some(false));
        // Newer than what a node must still have, so nothing new.
        pruning.note_state(&block(1200)).await;
        assert_eq!(verdict(1100).await, Some(false));
        pruning.note_state(&block(1050)).await;
        assert_eq!(verdict(1050).await, Some(false));
        tokio::time::advance(READ_VALID_FOR).await;
        assert_eq!(verdict(5000).await, None);
        pruning.note_state(&block(4000)).await;
        assert_eq!(verdict(5000).await, Some(false));
    }

    #[tokio::test(start_paused = true)]
    async fn a_state_that_is_read_later_withdraws_verdicts_about_it_and_newer_ones() {
        let pruning = Pruning::default();
        confirm(&pruning, Endpoint::Plain, &block(100)).await;
        assert_eq!(pruning.known_verdict(&block(50)).await, Some(true));
        pruning.note_state(&block(101)).await;
        assert_eq!(withdrawn(&pruning).await, 0);
        pruning.note_state(&block(60)).await;
        assert_eq!(withdrawn(&pruning).await, 1);
        assert_eq!(pruning.known_verdict(&block(50)).await, None);
        pruning.note_state(&block(40)).await;
        assert_eq!(withdrawn(&pruning).await, 2);
    }

    /// Its cache may hold a state that all of its nodes have dropped.
    #[tokio::test(start_paused = true)]
    async fn a_state_from_a_gateway_withdraws_nothing_but_a_silent_node_does() {
        let pruning = Pruning::default();
        confirm(&pruning, Endpoint::Gateway(2), &block(100)).await;
        pruning.note_state(&block(60)).await;
        assert_eq!(pruning.known_verdict(&block(100)).await, Some(true));
        // All of these had said that they lack the state.
        pruning.note_silence(CHAIN, 2).await;
        assert_eq!(withdrawn(&pruning).await, 0);
        assert_eq!(pruning.known_verdict(&block(100)).await, None);
        pruning.note_silence(CHAIN, 3).await;
        assert_eq!(withdrawn(&pruning).await, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_verdict_counts_for_older_blocks_and_for_a_minute() {
        let pruning = Pruning::default();
        confirm(&pruning, Endpoint::Plain, &block(100)).await;
        assert_eq!(pruning.known_verdict(&block(101)).await, None);
        tokio::time::advance(PRUNED_VALID_FOR).await;
        assert_eq!(pruning.known_verdict(&block(100)).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_with_the_state_is_taken_for_present_for_a_few_seconds() {
        let pruning = Pruning::default();
        let mut found = pruning.findings.entry_async(CHAIN).await.or_default();
        found.found = Some((100, Instant::now()));
        drop(found);
        assert_eq!(pruning.known_verdict(&block(99)).await, None);
        assert_eq!(pruning.known_verdict(&block(100)).await, Some(false));
        tokio::time::advance(FOUND_VALID_FOR).await;
        assert_eq!(pruning.known_verdict(&block(100)).await, None);
    }

    /// Longest wait between two attempts of a read whose every attempt fails with `message`, just
    /// after a survey found a node with the state. Nothing is sent.
    async fn longest_wait(message: &'static str) -> Duration {
        let config = crate::ErpcConfig::from_base_url("http://127.0.0.1:9", &[CHAIN]).unwrap();
        let client = ErpcClient::new(config).unwrap();
        let pruning = &client.evidence().pruning;
        let mut found = pruning.findings.entry_async(CHAIN).await.or_default();
        found.found = Some((100, Instant::now()));
        drop(found);
        let mut attempts = Vec::new();
        let attempt = || {
            attempts.push(Instant::now());
            let error = TransportError::ErrorResp(ErrorPayload {
                code: -32000,
                message: message.into(),
                data: None,
            });
            let failed = FailedAttempt::new(CHAIN, METHOD, &error);
            async { Err::<(), _>(failed) }
        };
        // Long enough for the longest waits, and over before another survey is due.
        let budget = RetryBudget::new(Duration::from_secs(4));
        let header = block(100);
        let read = client.read_until_answered(&header, METHOD, &budget, Divisible::No, attempt);
        let error = read.await.unwrap_err().into_error();
        assert!(matches!(error, RpcError::ReadUnanswered { .. }), "{error}");
        let later = attempts.iter().skip(1);
        let waits = attempts.iter().zip(later).map(|(&from, &to)| to - from);
        waits.max().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_repeats_sooner_while_another_node_has_the_state() {
        // The clock counts whole milliseconds.
        let limit = Duration::from_millis(401);
        assert!(longest_wait("missing trie node 0b1e (path )").await <= limit);
        // A refusal for the rate needs the longer waits.
        assert!(longest_wait("rate limit exceeded").await >= Duration::from_millis(500));
    }
}
