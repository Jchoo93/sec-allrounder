-- Phase 1 스키마. events/audit_log 는 스펙 2.6 그대로, 나머지는 Phase 1 운영 테이블.
-- findings / suppressions 는 Phase 2(scanner·triage) 마이그레이션에서 추가한다.
create table if not exists events (
  id text primary key, tenant_id text not null, source text not null,
  source_event_id text, occurred_at timestamptz not null, received_at timestamptz default now(),
  severity text not null, severity_raw text, category text not null, title text not null,
  host jsonb, workspace jsonb, resource jsonb, actor jsonb, evidence jsonb,
  dedupe_key text not null, occurrence_count int default 1, last_seen_at timestamptz,
  triage jsonb, raw_ref text,
  group_key text not null           -- dedupe_key 에서 시간 버킷을 뺀 값 (알림 60초 집계용)
);
create unique index if not exists events_tenant_dedupe on events (tenant_id, dedupe_key);
create index if not exists events_tenant_time on events (tenant_id, occurred_at desc);
create index if not exists events_tenant_sev_time on events (tenant_id, severity, occurred_at desc);

create table if not exists audit_log (
  id bigserial primary key, tenant_id text, actor text, action text, target text,
  payload_hash text, model text, tokens_in int, tokens_out int, latency_ms int,
  decision jsonb, created_at timestamptz default now()
);

-- 소스 이벤트 ID 단위 중복 제거 (falcosidekick uuid 가 webhook·syslog 두 경로로 오는 경우 등)
create table if not exists ingest_seen (
  tenant_id text not null, source text not null, source_event_id text not null,
  first_seen timestamptz not null default now(),
  primary key (tenant_id, source, source_event_id)
);

-- alerts.json tail 위치 (재시작 시 이어 읽기)
create table if not exists tail_offsets (
  path text primary key, inode bigint not null, "offset" bigint not null,
  updated_at timestamptz not null default now()
);

-- 처리 실패. 원문은 저장하지 않는다(해시·크기·사유만)
create table if not exists dead_letter (
  id bigserial primary key, tenant_id text, stage text not null, reason text not null,
  payload_hash text, payload_size int, created_at timestamptz not null default now()
);

create table if not exists notifications (
  id bigserial primary key, tenant_id text not null, event_id text not null references events(id),
  group_key text not null, channel text not null default 'slack',
  status text not null,              -- sent | aggregated | failed | skipped
  parent_id bigint references notifications(id),
  attempts int not null default 0, error text,
  created_at timestamptz not null default now(), sent_at timestamptz
);
create unique index if not exists notifications_event on notifications (event_id, channel);
create index if not exists notifications_group_time on notifications (tenant_id, group_key, sent_at desc);
