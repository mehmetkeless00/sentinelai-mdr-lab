export type Severity = "informational" | "low" | "medium" | "high" | "critical";
export type AlertStatus = "new" | "in_progress" | "escalated" | "resolved";
export type Disposition = "true_positive" | "false_positive" | "benign_true_positive";
export type Role = "viewer" | "analyst" | "admin";

export interface User { id: number; username: string; display_name: string; role: Role; is_active: boolean }
export interface Page<T> { items: T[]; total: number; page: number; page_size: number }
export interface Note { id: number; author: string; body: string; created_at: string }
export interface Audit {
  id: number; actor: string; action: string; entity_type: string; entity_id: string;
  details: Record<string, unknown>; created_at: string;
}

export interface SecurityEvent {
  id: number; event_id: string; timestamp: string; received_at: string; source_type: string;
  event_category: string; event_action: string; event_outcome: string; severity: Severity;
  source_ip: string | null; source_port: number | null; destination_ip: string | null;
  destination_port: number | null; hostname: string | null; username: string | null;
  process_name: string | null; parent_process: string | null; command_line: string | null;
  file_hash: string | null; domain: string | null; url: string | null;
  network_protocol: string | null; bytes_out: number | null; message: string;
  attributes: Record<string, unknown>; simulation_run_id: number | null;
}
export interface IndicatorHit {
  id: number; type: string; value: string; reputation: string; confidence: number;
  source: string; field: string; event_count: number;
}
export interface EventDetail extends SecurityEvent {
  raw_event: Record<string, unknown>; alert_ids: number[]; indicators: IndicatorHit[];
}
export interface EventPage { items: SecurityEvent[]; next_cursor: string | null; total: number; total_capped: boolean }
export interface IngestResult {
  batch_id: number; received: number; accepted: number; duplicates: number; rejected: number;
  duration_ms: number; errors: { line: number; reason: string }[];
}

export interface Alert {
  id: number; rule_id: string; rule_version: number; title: string; severity: Severity;
  confidence: number; status: AlertStatus; disposition: Disposition | null;
  resolution_reason: string | null; assigned_to: string | null; hostname: string | null;
  username: string | null; source_ip: string | null; destination_ip: string | null;
  event_count: number; occurrences: number; first_event_at: string; last_event_at: string;
  created_at: string; updated_at: string; acknowledged_at: string | null;
  resolved_at: string | null; detection_latency_ms: number | null; is_simulated: boolean;
}
export interface Condition { field: string; op: string; value: unknown }
export interface RuleDefinition {
  rule_id: string; name: string; description: string; type: string; severity: Severity;
  confidence: number; event_source: string[];
  selection: { all: Condition[]; any: Condition[] } | null;
  steps: { name: string; min_count: number; selection: { all: Condition[]; any: Condition[] } }[];
  exclusions: Condition[]; threshold: number; value_field: string | null;
  time_window_seconds: number; lookback_days: number; min_history: number;
  grouping_fields: string[]; mitre: { tactic: string; technique: string }[];
  modifiers: { when: Condition; confidence: number; reason: string }[];
  investigation_guidance: string[]; false_positives: string[]; spl: string;
}
export interface Technique { id: string; tactic: string; name: string; description: string; url: string }
export interface Explanation {
  rule_type: string; group: Record<string, unknown>;
  conditions: { field: string; op: string; expected: unknown; observed: unknown; step: string | null; group: string }[];
  measured: { label: string; value: number; threshold: number };
  window_seconds: number | null; steps: { name: string; min_count: number }[];
  base_confidence: number; confidence_modifiers: { reason: string; change: number }[];
  baseline?: { field: string; new_value: string; known_values: string[]; history_events: number; lookback_days: number };
}
export interface LinkReasons {
  role?: string; matched_alert_id?: number; score?: number; threshold?: number; caveat?: string;
  breakdown?: { kind: string; points: number; detail: string }[]; related_incidents?: number[];
}
export interface AlertDetail extends Alert {
  explanation: Explanation; entities: Record<string, string[]>;
  priority: { level: string; reasons: string[] }; rule: RuleDefinition; techniques: Technique[];
  events: SecurityEvent[]; context_events: SecurityEvent[]; indicators: IndicatorHit[];
  related_alerts: Alert[];
  incident: { id: number; title: string; status: string; severity: Severity; score: number | null; reasons: LinkReasons } | null;
  asset: { hostname: string; asset_type: string; owner: string | null; criticality: string } | null;
  notes: Note[]; history: Audit[];
}

export interface Incident {
  id: number; title: string; severity: Severity; status: string; classification: string | null;
  assigned_to: string | null; created_by: string; resolution_summary: string | null;
  first_event_at: string | null; last_event_at: string | null; created_at: string;
  updated_at: string; contained_at: string | null; closed_at: string | null;
  is_simulated: boolean; alert_count: number;
}
export interface TimelineItem {
  at: string; kind: "event" | "alert" | "action" | "note"; title: string; detail: string;
  ref_id: number | null; severity: Severity | null;
}
export interface ResponseAction {
  id: number; action_type: string; target: string; rationale: string; state: string;
  decided_by: string | null; decided_at: string | null; created_at: string;
}
export interface IncidentDetail extends Omit<Incident, "alert_count"> {
  alerts: (Alert & { link_score: number | null; link_reasons: LinkReasons; linked_by: string; tactics: string[] })[];
  affected_assets: { hostname: string; criticality: string | null; asset_type: string | null }[];
  affected_identities: string[]; techniques: Technique[]; allowed_transitions: string[];
  evidence: { id: number; title: string; description: string; event_id: number | null; added_by: string; created_at: string }[];
  actions: ResponseAction[]; notes: Note[]; timeline: TimelineItem[]; history: Audit[]; caveat: string;
}

export interface Rule {
  rule_id: string; name: string; rule_type: string; severity: Severity; confidence: number;
  enabled: boolean; version: number; updated_at: string; definition: RuleDefinition;
  alert_count: number; false_positives: number; resolved: number;
}
export interface RuleDetail extends Rule {
  techniques: Technique[];
  versions: { version: number; changed_by: string; change_note: string; created_at: string }[];
}
export interface BacktestSide {
  events_scanned: number; hit_count: number;
  hits: { group: Record<string, unknown>; measured: number; confidence: number; event_count: number; first_event_at: string; last_event_at: string }[];
}
export interface Matrix {
  attack: { version: string; source_url: string; source_sha256: string; source_modified: string; retrieved_at: string; notice: string; terms_url: string };
  disclaimer: string;
  summary: { covered_techniques: number; total_techniques: number; covered_tactics: number; total_tactics: number };
  tactics: {
    id: string; name: string; shortname: string; url: string; technique_total: number;
    techniques: { id: string; name: string; url: string; alert_count: number; enabled_rules: number; rules: { rule_id: string; name: string; enabled: boolean }[] }[];
  }[];
}
export interface TechniqueDetail {
  id: string; name: string; tactics: string[]; url: string; description: string; attack_version: string;
  rules: { rule_id: string; name: string; enabled: boolean }[];
  alerts: { id: number; title: string; severity: Severity; status: string }[];
  incidents: { id: number; title: string; severity: Severity; status: string }[];
}
export interface Indicator {
  id: number; indicator_type: string; value: string; reputation: string; confidence: number;
  source: string; description: string; tags: string[]; first_seen: string | null;
  last_seen: string | null; created_at: string; match_count: number;
}
export interface Citation { chunk_id: string; title: string; section: string; source: string; url: string | null; kind: string }
export interface Statement { text: string; evidence: string[] }
export interface Analysis {
  id: number; subject_type: string; subject_id: number; engine: "deterministic" | "llm";
  model: string | null; requested_by: string; duration_ms: number; created_at: string;
  validation: { accepted: boolean; problems: string[] };
  output: {
    summary: string; executive_summary: string; severity_assessment: string; confidence_assessment: string;
    observed_facts: Statement[]; hypotheses: Statement[]; mitre_techniques: { id: string; relevance: string }[];
    investigation_steps: string[]; response_recommendations: string[]; false_positive_considerations: string[];
    missing_evidence: string[]; limitations: string[];
    evidence_references: { id: string; event_id: number; timestamp: string; message: string }[];
    citations: Citation[];
  };
}
export interface AiStatus {
  provider: string; model: string | null; available: boolean; retrieval: string;
  knowledge: { documents_by_kind: Record<string, number>; chunks: number };
}
export interface Answer {
  question: string; engine: "retrieval" | "llm"; model: string | null; answer: string | null;
  notice: string; passages: (Citation & { text: string; score: number })[]; problems: string[];
}
export interface Scenario {
  id: string; name: string; category: string; description: string; expected_rules: string[];
  expects_incident: boolean; expected_outcome: string; suggested_verdict: string;
}
export interface Run { id: number; scenario_id: string; seed: number; started_by: string; event_count: number; expected_rules: string[]; created_at: string }
export interface RunDetail extends Run {
  state: "processing" | "done" | "failed"; alerts: Alert[]; incident_ids: number[];
  missing_rules: string[]; unexpected_rules: string[]; matches_expectation: boolean;
}
export interface Overview {
  period: { start: string; end: string; bucket: string };
  totals: { events: number; alerts: number; active_alerts: number; critical_alerts: number; open_incidents: number; closed_incidents: number };
  events_over_time: { at: string; count: number }[]; alerts_over_time: { at: string; count: number }[];
  alerts_by_severity: Partial<Record<Severity, number>>; alerts_by_status: Partial<Record<AlertStatus, number>>;
  verdicts: Partial<Record<Disposition, number>>; incidents_by_status: Record<string, number>;
  incidents_by_classification: Record<string, number>;
  top_rules: { rule_id: string; name: string; count: number }[];
  top_assets: { hostname: string; criticality: string | null; count: number }[];
  top_users: { username: string; count: number }[];
  false_positive_rate: number | null; resolved_alerts: number;
  attack_coverage: { techniques: number; tactics: number };
  timing: Record<"mttd_seconds" | "mttd_simulated_seconds" | "detection_latency_seconds" | "mttr_seconds" | "time_to_acknowledge_seconds", number | null>;
  definitions: Record<string, string>;
}
