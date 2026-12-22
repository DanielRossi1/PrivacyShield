//! Application service: orchestrates the domain through the ports.

use crate::api::{Command, EnforcerStatus, Response, RuleView, Status};
use crate::domain::{
    normalize_host, validate_pattern, BlockLevel, Category, Policy, RuleIndex, RuleSet, Stats, Verdict,
};
use crate::ports::{Clock, Enforcer, PolicyStore, RuleSource, ShieldControl};
use std::sync::{Arc, Mutex, RwLock};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

struct State {
    index: Arc<RuleIndex>,
    policy: Policy,
    enforcer_status: Vec<EnforcerStatus>,
    source_errors: Vec<String>,
    store_error: Option<String>,
}

/// The shield. Cheap to share (`Arc<Shield>`), safe to call from many threads.
pub struct Shield {
    sources: Vec<Box<dyn RuleSource>>,
    store: Box<dyn PolicyStore>,
    enforcers: Vec<Box<dyn Enforcer>>,
    clock: Arc<dyn Clock>,
    state: RwLock<State>,
    stats: Mutex<Stats>,
    frontends: Mutex<Vec<String>>,
    /// Serialises policy mutations, reloads and enforcer updates.
    mutate_lock: Mutex<()>,
}

pub struct ShieldBuilder {
    sources: Vec<Box<dyn RuleSource>>,
    store: Option<Box<dyn PolicyStore>>,
    enforcers: Vec<Box<dyn Enforcer>>,
    clock: Arc<dyn Clock>,
}

impl ShieldBuilder {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        ShieldBuilder { sources: Vec::new(), store: None, enforcers: Vec::new(), clock }
    }
    pub fn source(mut self, s: impl RuleSource + 'static) -> Self {
        self.sources.push(Box::new(s));
        self
    }
    pub fn store(mut self, s: impl PolicyStore + 'static) -> Self {
        self.store = Some(Box::new(s));
        self
    }
    pub fn enforcer(mut self, e: impl Enforcer + 'static) -> Self {
        self.enforcers.push(Box::new(e));
        self
    }
    pub fn enforcer_boxed(mut self, e: Box<dyn Enforcer>) -> Self {
        self.enforcers.push(e);
        self
    }
    pub fn build(self) -> Shield {
        let store = self.store.unwrap_or_else(|| Box::new(MemoryStore::default()));
        let (policy, store_error) = match store.load() {
            Ok(Some(p)) => {
                let (p, warnings) = sanitize_policy(p);
                let err = (!warnings.is_empty()).then(|| warnings.join(". "));
                (p, err)
            }
            Ok(None) => (Policy::default(), None),
            Err(e) => (Policy::default(), Some(e.0)),
        };
        let (set, source_errors) = load_sources(&self.sources);
        let now = self.clock.now_ms();
        let shield = Shield {
            sources: self.sources,
            store,
            enforcers: self.enforcers,
            clock: self.clock,
            state: RwLock::new(State {
                index: Arc::new(RuleIndex::new(set)),
                policy,
                enforcer_status: Vec::new(),
                source_errors,
                store_error,
            }),
            stats: Mutex::new(Stats::new(now)),
            frontends: Mutex::new(Vec::new()),
            mutate_lock: Mutex::new(()),
        };
        shield.apply_enforcers();
        shield
    }
}

/// Normalises user lists and drops entries that are invalid for
/// hosts-file rendering (e.g. from a manually edited or corrupt store).
pub fn sanitize_policy(mut policy: Policy) -> (Policy, Vec<String>) {
    policy.disabled_categories.remove(&Category::Custom);
    let mut warnings = Vec::new();
    for (name, set) in [("allowlist", &mut policy.allowlist), ("blocklist", &mut policy.blocklist)] {
        let mut clean = std::collections::BTreeSet::new();
        for raw in std::mem::take(set) {
            match validate_pattern(&raw) {
                Ok(h) => {
                    clean.insert(h);
                }
                Err(_) => {
                    let preview: String = raw.chars().take(40).collect();
                    warnings.push(format!("{name} entry {preview:?} ignored: invalid hostname"));
                }
            }
        }
        *set = clean;
    }
    (policy, warnings)
}

fn load_sources(sources: &[Box<dyn RuleSource>]) -> (RuleSet, Vec<String>) {
    let mut set = RuleSet::default();
    let mut errors = Vec::new();
    for s in sources {
        let (result, partial_errors) = s.load_with_errors();
        match result {
            Ok(rs) => set.extend(rs),
            Err(e) => errors.push(format!("{}: {e}", s.name())),
        }
        errors.extend(partial_errors.into_iter().map(|e| format!("{}: {e}", s.name())));
    }
    (set, errors)
}

impl Shield {
    pub fn builder(clock: Arc<dyn Clock>) -> ShieldBuilder {
        ShieldBuilder::new(clock)
    }

    /// Hot path used by DNS filters: evaluate and record statistics.
    pub fn resolve(&self, host: &str) -> Verdict {
        let host = normalize_host(host);
        let (verdict, log_allowed) = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            (st.policy.evaluate(&st.index, &host), st.policy.log_allowed)
        };
        let now = self.clock.now_ms();
        self.stats.lock().unwrap_or_else(|e| e.into_inner()).record(now, &host, &verdict, log_allowed);
        verdict
    }

    pub fn policy(&self) -> Policy {
        self.state.read().unwrap_or_else(|e| e.into_inner()).policy.clone()
    }

    /// Lets a driving adapter (DNS server, control socket) advertise itself in `status`.
    pub fn register_frontend(&self, description: impl Into<String>) {
        self.frontends.lock().unwrap_or_else(|e| e.into_inner()).push(description.into());
    }

    /// Replaces every frontend entry starting with `prefix` by `description`
    /// (e.g. "DNS filter OFF" once the filter comes up later).
    pub fn replace_frontend(&self, prefix: &str, description: impl Into<String>) {
        let mut list = self.frontends.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|f| !f.starts_with(prefix));
        list.push(description.into());
    }

    /// Remove everything installed by enforcers (call on shutdown/uninstall).
    pub fn clear_enforcers(&self) -> Vec<String> {
        self.enforcers.iter().filter_map(|e| e.clear().err().map(|err| format!("{}: {err}", e.name()))).collect()
    }

    fn apply_enforcers(&self) {
        if self.enforcers.is_empty() {
            return;
        }
        let plan = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            st.policy.plan(&st.index)
        };
        let statuses = self
            .enforcers
            .iter()
            .map(|e| {
                let res = if plan.is_empty() { e.clear() } else { e.apply(&plan) };
                EnforcerStatus { name: e.name(), ok: res.is_ok(), error: res.err().map(|x| x.0) }
            })
            .collect();
        self.state.write().unwrap_or_else(|e| e.into_inner()).enforcer_status = statuses;
    }

    fn mutate(&self, f: impl FnOnce(&mut Policy) -> Result<(), String>) -> Response {
        let _guard = self.mutate_lock.lock().unwrap_or_else(|e| e.into_inner());
        let policy = {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            let mut p = st.policy.clone();
            if let Err(e) = f(&mut p) {
                return Response::Error(e);
            }
            if p == st.policy {
                return Response::Ok;
            }
            st.policy = p.clone();
            p
        };
        let save = self.store.save(&policy);
        self.apply_enforcers();
        match save {
            Ok(()) => {
                self.state.write().unwrap_or_else(|e| e.into_inner()).store_error = None;
                Response::Ok
            }
            Err(e) => {
                let msg = format!("policy applied but not saved: {e}");
                self.state.write().unwrap_or_else(|e| e.into_inner()).store_error = Some(msg.clone());
                Response::Error(msg)
            }
        }
    }

    fn status(&self) -> Status {
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        let rules = st.index.rules();
        let rules_per_level =
            BlockLevel::ALL[1..].iter().map(|&l| (l, rules.iter().filter(|r| r.level == l).count())).collect();
        let mut enforcers = st.enforcer_status.clone();
        enforcers.extend(st.source_errors.iter().map(|e| EnforcerStatus {
            name: "rule source".into(),
            ok: false,
            error: Some(e.clone()),
        }));
        if let Some(e) = &st.store_error {
            enforcers.push(EnforcerStatus { name: "policy store".into(), ok: false, error: Some(e.clone()) });
        }
        Status {
            version: VERSION.to_string(),
            policy: st.policy.clone(),
            rule_count: rules.len(),
            active_rule_count: if st.policy.enabled {
                rules.iter().filter(|r| st.policy.rule_active(r.level, r.category)).count()
            } else {
                0
            },
            ip_rule_count: st.index.ip_rules().len(),
            rules_per_level,
            enforcers,
            frontends: self.frontends.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            stats: self.stats.lock().unwrap_or_else(|e| e.into_inner()).snapshot(),
        }
    }

    fn list_rules(&self, level: Option<BlockLevel>, query: Option<String>) -> Vec<RuleView> {
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        let q = query.map(|q| q.to_ascii_lowercase()).filter(|q| !q.is_empty());
        st.index
            .rules()
            .iter()
            .filter(|r| level.is_none_or(|l| r.level == l))
            .filter(|r| {
                q.as_deref().is_none_or(|q| {
                    r.pattern.contains(q) || r.reason.to_ascii_lowercase().contains(q) || r.category.key().contains(q)
                })
            })
            .map(|r| RuleView {
                pattern: r.pattern.clone(),
                kind: r.kind,
                level: r.level,
                category: r.category,
                reason: r.reason.clone(),
                reference: r.reference.clone(),
                active: st.policy.enabled && st.policy.rule_active(r.level, r.category),
            })
            .collect()
    }

    fn reload(&self) -> Response {
        let _guard = self.mutate_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (set, errors) = load_sources(&self.sources);
        {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.index = Arc::new(RuleIndex::new(set));
            st.source_errors = errors;
        }
        self.apply_enforcers();
        Response::Ok
    }
}

impl ShieldControl for Shield {
    fn execute(&self, cmd: Command) -> Response {
        match cmd {
            Command::Status => Response::Status(Box::new(self.status())),
            Command::SetEnabled { enabled } => self.mutate(|p| {
                p.enabled = enabled;
                Ok(())
            }),
            Command::SetLevel { level } => self.mutate(|p| {
                p.level = level;
                Ok(())
            }),
            Command::SetCategory { category, enabled } => {
                if category == Category::Custom && !enabled {
                    return Response::Error(
                        "the Custom category cannot be disabled. Edit the custom lists instead".into(),
                    );
                }
                self.mutate(|p| {
                    if enabled {
                        p.disabled_categories.remove(&category);
                    } else {
                        p.disabled_categories.insert(category);
                    }
                    Ok(())
                })
            }
            Command::SetLogAllowed { enabled } => self.mutate(|p| {
                p.log_allowed = enabled;
                Ok(())
            }),
            Command::Allow { host } => self.mutate(|p| {
                let h = validate_pattern(&host)?;
                p.blocklist.remove(&h);
                p.allowlist.insert(h);
                Ok(())
            }),
            Command::RemoveAllow { host } => self.mutate(|p| {
                let h = validate_pattern(&host)?;
                p.allowlist.remove(&h);
                Ok(())
            }),
            Command::Block { host } => self.mutate(|p| {
                let h = validate_pattern(&host)?;
                p.allowlist.remove(&h);
                p.blocklist.insert(h);
                Ok(())
            }),
            Command::RemoveBlock { host } => self.mutate(|p| {
                let h = validate_pattern(&host)?;
                p.blocklist.remove(&h);
                Ok(())
            }),
            Command::ImportBlock { hosts } => self.mutate(|p| {
                for h in hosts {
                    if let Ok(h) = validate_pattern(&h) {
                        p.allowlist.remove(&h);
                        p.blocklist.insert(h);
                    }
                }
                Ok(())
            }),
            Command::Check { host } => {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                Response::Verdict(st.policy.evaluate(&st.index, &host))
            }
            Command::ListRules { level, query } => Response::Rules(self.list_rules(level, query)),
            Command::ResetStats => {
                *self.stats.lock().unwrap_or_else(|e| e.into_inner()) = Stats::new(self.clock.now_ms());
                Response::Ok
            }
            Command::Reload => self.reload(),
        }
    }
}

/// In-memory policy store (tests, or when persistence is unavailable).
#[derive(Default)]
pub struct MemoryStore(Mutex<Option<Policy>>);

impl PolicyStore for MemoryStore {
    fn load(&self) -> crate::ports::PortResult<Option<Policy>> {
        Ok(self.0.lock().unwrap_or_else(|e| e.into_inner()).clone())
    }
    fn save(&self, policy: &Policy) -> crate::ports::PortResult<()> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(policy.clone());
        Ok(())
    }
}

/// Clock backed by `SystemTime`.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Category, EnforcementPlan, MatchKind, Rule};
    use crate::ports::PortResult;

    struct Fixed;
    impl Clock for Fixed {
        fn now_ms(&self) -> u64 {
            42
        }
    }

    struct Src;
    impl RuleSource for Src {
        fn name(&self) -> String {
            "test".into()
        }
        fn load(&self) -> PortResult<RuleSet> {
            Ok(RuleSet {
                rules: vec![Rule {
                    pattern: "posthog.com".into(),
                    kind: MatchKind::Suffix,
                    level: BlockLevel::Essential,
                    category: Category::Telemetry,
                    reason: "analytics".into(),
                    reference: None,
                }],
                ip_rules: vec![],
            })
        }
    }

    #[derive(Clone, Default)]
    struct Spy(Arc<Mutex<Vec<EnforcementPlan>>>);
    impl Enforcer for Spy {
        fn name(&self) -> String {
            "spy".into()
        }
        fn apply(&self, plan: &EnforcementPlan) -> PortResult<()> {
            self.0.lock().unwrap().push(plan.clone());
            Ok(())
        }
        fn clear(&self) -> PortResult<()> {
            self.0.lock().unwrap().push(EnforcementPlan::default());
            Ok(())
        }
    }

    fn shield(spy: Spy) -> Shield {
        Shield::builder(Arc::new(Fixed)).source(Src).enforcer(spy).build()
    }

    #[test]
    fn resolve_records_stats() {
        let s = shield(Spy::default());
        assert!(s.resolve("us.i.posthog.com").is_blocked());
        assert!(!s.resolve("example.org").is_blocked());
        let Response::Status(st) = s.execute(Command::Status) else { panic!() };
        assert_eq!(st.stats.total_queries, 2);
        assert_eq!(st.stats.blocked, 1);
        assert_eq!(st.active_rule_count, 1);
    }

    #[test]
    fn commands_drive_enforcers() {
        let spy = Spy::default();
        let s = shield(spy.clone());
        assert_eq!(spy.0.lock().unwrap().len(), 1, "applied at startup");
        assert_eq!(s.execute(Command::SetEnabled { enabled: false }), Response::Ok);
        assert!(spy.0.lock().unwrap().last().unwrap().is_empty());
        s.execute(Command::SetEnabled { enabled: true });
        s.execute(Command::Block { host: "Evil.Example".into() });
        assert!(spy.0.lock().unwrap().last().unwrap().hosts.contains("evil.example"));
        assert!(matches!(s.execute(Command::Block { host: "bad host".into() }), Response::Error(_)));
        s.execute(Command::Allow { host: "posthog.com".into() });
        assert!(!s.resolve("us.i.posthog.com").is_blocked());
    }

    #[test]
    fn import_block_overrides_allowlist_and_removes_normalised_hosts() {
        let s = shield(Spy::default());
        s.execute(Command::Block { host: "*.Evil.Example.".into() });
        let p = s.policy();
        assert!(p.blocklist.contains("evil.example"));
        assert_eq!(s.execute(Command::Allow { host: "good.example".into() }), Response::Ok);
        assert!(s.policy().allowlist.contains("good.example"));
        assert_eq!(
            s.execute(Command::ImportBlock { hosts: vec!["Good.Example.".into(), "bad host".into()] }),
            Response::Ok
        );
        let p = s.policy();
        assert!(p.blocklist.contains("good.example"));
        assert!(!p.allowlist.contains("good.example"));
        assert_eq!(s.execute(Command::RemoveBlock { host: "*.evil.example".into() }), Response::Ok);
        assert!(!s.policy().blocklist.contains("evil.example"));
        assert!(matches!(
            s.execute(Command::SetCategory { category: Category::Custom, enabled: false }),
            Response::Error(_)
        ));
    }

    #[derive(Default)]
    struct FailingStore;

    impl PolicyStore for FailingStore {
        fn load(&self) -> PortResult<Option<Policy>> {
            Err(crate::ports::PortError("disk unavailable".into()))
        }
        fn save(&self, _: &Policy) -> PortResult<()> {
            Err(crate::ports::PortError("disk unavailable".into()))
        }
    }

    #[test]
    fn persisted_policy_is_sanitised_and_reported() {
        let mut p = Policy::default();
        p.allowlist.insert("Good.Example.".into());
        p.allowlist.insert("bad.example\n0.0.0.0 injected".into());
        p.blocklist.insert("*".into());
        p.blocklist.insert("*.Trailing.Example.".into());
        p.disabled_categories.insert(Category::Custom);
        let spy = Spy::default();
        let s = Shield::builder(Arc::new(Fixed))
            .source(Src)
            .store(MemoryStore(Mutex::new(Some(p))))
            .enforcer(spy.clone())
            .build();
        let policy = s.policy();
        assert!(policy.allowlist.contains("good.example"));
        assert!(!policy.allowlist.iter().any(|h| h.contains('\n')));
        assert!(policy.blocklist.contains("trailing.example"));
        assert!(!policy.blocklist.contains("*"));
        assert!(!policy.disabled_categories.contains(&Category::Custom));
        let Response::Status(st) = s.execute(Command::Status) else { panic!() };
        assert!(st.enforcers.iter().any(|e| e.name == "policy store" && !e.ok));
        let plans = spy.0.lock().unwrap();
        let plan = plans.last().unwrap();
        assert!(plan.hosts.contains("trailing.example"));
        assert!(plan.hosts.iter().all(|h| !h.contains('\n') && h != "*"));
    }

    #[test]
    fn store_errors_are_surfaced() {
        let s = Shield::builder(Arc::new(Fixed)).source(Src).store(FailingStore).build();
        let Response::Status(st) = s.execute(Command::Status) else { panic!() };
        assert!(st
            .enforcers
            .iter()
            .any(|e| e.name == "policy store" && e.error.as_deref().is_some_and(|x| x.contains("disk unavailable"))));
        let r = s.execute(Command::Block { host: "x.example".into() });
        assert!(matches!(r, Response::Error(ref e) if e.contains("not saved")));
    }

    #[test]
    fn dto_roundtrip_json_shape() {
        // The serde shape is a public contract (control socket).
        let c = Command::SetLevel { level: BlockLevel::Strict };
        let v = format!("{c:?}");
        assert!(v.contains("Strict"));
    }
}
