-- 10단계 비공개 백업/감사 테이블. 기존 notes 자료는 변경하지 않습니다.
create table if not exists public.byteback_note_backups (
  note_id uuid not null,
  owner_id uuid not null,
  title text not null,
  content text not null,
  content_sha256 text not null check (content_sha256 ~ '^[0-9a-f]{64}$'),
  created_at timestamptz not null default now(),
  primary key (note_id, owner_id)
);

create table if not exists public.byteback_note_restore_audit (
  id uuid primary key default gen_random_uuid(),
  note_id uuid not null,
  owner_id uuid not null,
  action text not null check (action in ('backup_created', 'restore_succeeded', 'restore_rejected')),
  created_at timestamptz not null default now()
);

alter table public.byteback_note_backups enable row level security;
alter table public.byteback_note_restore_audit enable row level security;
revoke all on table public.byteback_note_backups from public, anon, authenticated;
revoke all on table public.byteback_note_restore_audit from public, anon, authenticated;
grant select, insert, update on table public.byteback_note_backups to service_role;
grant select, insert on table public.byteback_note_restore_audit to service_role;
