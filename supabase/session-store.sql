-- 검토용: 실행 전 기존 테이블·권한·정책을 확인하세요.
begin;
create table public.byteback_sessions (
  session_hash text primary key check (session_hash ~ '^[0-9a-f]{64}$'),
  access_token text not null,
  expires_at timestamptz not null
);
alter table public.byteback_sessions enable row level security;
revoke all privileges on table public.byteback_sessions from public, anon, authenticated;
grant select, insert, delete on table public.byteback_sessions to service_role;
commit;
