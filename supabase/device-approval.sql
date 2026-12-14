-- 11단계 기기 공개키·승인 상태와 일회용 WebAuthn challenge 저장소.
-- 2026-12-14 기준 Aside 검토 후 적용된 설정의 재현 문서입니다. 운영 DB에 재실행하지 마세요.
begin;

create table if not exists public.byteback_devices (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null,
  credential_id text not null unique check (credential_id ~ '^[A-Za-z0-9_-]{16,1024}$'),
  public_key text not null check (public_key ~ '^[A-Za-z0-9_-]+$'),
  counter bigint not null default 0 check (counter >= 0),
  transports text[] not null default '{}',
  status text not null default 'pending' check (status in ('pending', 'approved', 'revoked')),
  created_at timestamptz not null default now(),
  approved_at timestamptz,
  check ((status = 'approved' and approved_at is not null) or (status <> 'approved' and approved_at is null))
);

create index if not exists byteback_devices_owner_status_created
  on public.byteback_devices (owner_id, status, created_at);

create table if not exists public.byteback_device_challenges (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null,
  session_hash text not null check (session_hash ~ '^[0-9a-f]{64}$'),
  action text not null check (action in ('registration', 'request')),
  challenge text not null,
  target_method text,
  target_path text,
  body_sha256 text check (body_sha256 is null or body_sha256 ~ '^[0-9a-f]{64}$'),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  check ((action = 'registration' and target_method is null and target_path is null and body_sha256 is null)
      or (action = 'request' and target_method is not null and target_path is not null and body_sha256 is not null))
);

create index if not exists byteback_device_challenges_expiry on public.byteback_device_challenges (expires_at);
alter table public.byteback_devices enable row level security;
alter table public.byteback_device_challenges enable row level security;
revoke all privileges on table public.byteback_devices from public, anon, authenticated;
revoke all privileges on table public.byteback_device_challenges from public, anon, authenticated;
grant select, insert on table public.byteback_devices to service_role;
grant update (counter) on table public.byteback_devices to service_role;
grant select, insert, delete on table public.byteback_device_challenges to service_role;

commit;

-- 검토 후 수동 승인할 때만 대상 행 하나를 지정해 아래 형태를 실행하세요.
-- UPDATE public.byteback_devices
-- SET status = 'approved', approved_at = now()
-- WHERE id = '<device-uuid>'::uuid AND owner_id = '<owner-uuid>'::uuid AND status = 'pending';
-- 갱신 행이 정확히 1개인지 확인하세요. 승인 SQL은 적용된 기본 테이블 설정과 별도입니다.
