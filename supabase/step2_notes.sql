-- 테이블 구조 참고용입니다. 기존 DB에 다시 실행하지 마세요.
begin;

create table public.notes (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid,
  title text not null,
  content text not null
);

alter table public.notes enable row level security;
revoke all privileges on table public.notes from public, anon, authenticated;

commit;
