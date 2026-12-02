-- ============================================================================
-- АЖЛЫН БҮРТГЭЛ — НУУЦЛАЛ, 1-р ХЭСЭГ (бэлтгэл)
-- Одоогийн сайтыг ЭВДЭХГҮЙ. Зөвхөн шинэ хүснэгт, шалгах үйлдлүүдийг нэмнэ.
-- Supabase → SQL Editor → энэ бүх бичвэрийг буулгаад Run дарна.
-- ============================================================================

create extension if not exists pgcrypto with schema extensions;

-- Нууц код, нууц үгийг ХЭШЛЭЖ (буцааж уншигдахгүйгээр) хадгалах хүснэгт
create table if not exists public.ajl_secrets(
  kind       text not null,              -- 'pin' | 'admin'
  staff_id   text not null default '',
  hash       text not null,
  updated_at timestamptz not null default now(),
  primary key (kind, staff_id)
);
-- Нэвтэрсэн хүмүүсийн түр түлхүүр
create table if not exists public.ajl_sessions(
  token      text primary key,
  staff_id   text not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
-- Буруу код оруулалтын тоолуур (5 удаа буруу → 15 минут түгжинэ)
create table if not exists public.ajl_login_fails(
  key          text primary key,
  fails        int not null default 0,
  locked_until timestamptz
);
alter table public.ajl_secrets     enable row level security;
alter table public.ajl_sessions    enable row level security;
alter table public.ajl_login_fails enable row level security;
revoke all on public.ajl_secrets, public.ajl_sessions, public.ajl_login_fails from anon, authenticated;

-- ── Туслах: main мөрийн өгөгдөл ──────────────────────────────────────────────
create or replace function public.ajl_main() returns jsonb
language sql stable security definer set search_path = public as $$
  select data::jsonb from public.app_data where id = 'main'
$$;

-- ── Туслах: одоогийн хүсэлтийн түлхүүрээр нэвтэрсэн ажилтан ─────────────────
create or replace function public.ajl_session_staff() returns text
language sql stable security definer set search_path = public as $$
  select s.staff_id from public.ajl_sessions s
  where s.token = nullif(current_setting('request.headers', true)::json->>'x-ajl-session', '')
    and s.expires_at > now()
$$;
create or replace function public.ajl_session_ok() returns boolean
language sql stable security definer set search_path = public as $$
  select public.ajl_session_staff() is not null
$$;
create or replace function public.ajl_is_admin(p_staff text) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((
    select (s->>'isAdmin')::boolean from jsonb_array_elements(public.ajl_main()->'staff') s
    where s->>'id' = p_staff limit 1), false)
$$;

-- ── Одоогийн өгөгдлөөс код, нууц үгийг хэшлэж авах (өөрчлөгдсөн бол шинэчилнэ) ──
create or replace function public.ajl_harvest_secrets() returns void
language plpgsql security definer set search_path = public, extensions as $$
declare st jsonb; p text; pw text;
begin
  for st in select * from jsonb_array_elements(coalesce(public.ajl_main()->'staff','[]'::jsonb)) loop
    p := coalesce(nullif(st->>'pin',''), lpad(st->>'id', 4, '0'));
    insert into public.ajl_secrets(kind, staff_id, hash)
      values ('pin', st->>'id', crypt(p, gen_salt('bf')))
    on conflict (kind, staff_id) do update set hash = excluded.hash, updated_at = now()
      where nullif(st->>'pin','') is not null
        and crypt(st->>'pin', public.ajl_secrets.hash) <> public.ajl_secrets.hash;
  end loop;
  pw := nullif(public.ajl_main()->>'adminPassword', '');
  insert into public.ajl_secrets(kind, staff_id, hash)
    values ('admin', '', crypt(coalesce(pw, 'admin2026'), gen_salt('bf')))
  on conflict (kind, staff_id) do update set hash = excluded.hash, updated_at = now()
    where pw is not null and crypt(pw, public.ajl_secrets.hash) <> public.ajl_secrets.hash;
end $$;
revoke all on function public.ajl_harvest_secrets() from public, anon, authenticated;
select public.ajl_harvest_secrets();

-- ── Нэвтрэх цэсэнд зөвхөн нэр, хэлтэс (код, албан тушаал, үүрэг ОГТ гарахгүй) ──
create or replace function public.ajl_staff_list() returns jsonb
language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', s->'id', 'name', s->>'name', 'dept', s->>'dept')), '[]'::jsonb)
  from jsonb_array_elements(coalesce(public.ajl_main()->'staff','[]'::jsonb)) s
$$;

-- ── Түгжээ шалгах / тоолох ────────────────────────────────────────────────────
create or replace function public.ajl_check_lock(p_key text) returns int
language plpgsql security definer set search_path = public as $$
declare lu timestamptz;
begin
  select locked_until into lu from public.ajl_login_fails where key = p_key;
  if lu is not null and lu > now() then
    return greatest(1, ceil(extract(epoch from (lu - now())) / 60)::int);
  end if;
  return 0;
end $$;
create or replace function public.ajl_register_fail(p_key text) returns void
language plpgsql security definer set search_path = public as $$
begin
  insert into public.ajl_login_fails(key, fails) values (p_key, 1)
  on conflict (key) do update set fails = public.ajl_login_fails.fails + 1;
  update public.ajl_login_fails set fails = 0, locked_until = now() + interval '15 minutes'
  where key = p_key and fails >= 5;
end $$;
create or replace function public.ajl_new_session(p_staff text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare t text := encode(gen_random_bytes(32), 'hex');
begin
  delete from public.ajl_sessions where expires_at < now();
  insert into public.ajl_sessions(token, staff_id, expires_at) values (t, p_staff, now() + interval '60 days');
  return t;
end $$;
revoke all on function public.ajl_check_lock(text), public.ajl_register_fail(text), public.ajl_new_session(text)
  from public, anon, authenticated;

-- ── Ажилтан нэвтрэх ───────────────────────────────────────────────────────────
create or replace function public.ajl_login(p_staff text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare k text := 'pin:' || coalesce(p_staff,''); m int; h text;
begin
  m := public.ajl_check_lock(k);
  if m > 0 then return jsonb_build_object('ok', false, 'error', 'locked', 'minutes', m); end if;
  if not exists (select 1 from jsonb_array_elements(coalesce(public.ajl_main()->'staff','[]'::jsonb)) s where s->>'id' = p_staff) then
    perform public.ajl_register_fail(k);
    return jsonb_build_object('ok', false, 'error', 'bad');
  end if;
  select hash into h from public.ajl_secrets where kind = 'pin' and staff_id = p_staff;
  if (h is not null and crypt(coalesce(p_pin,''), h) = h)
     or (h is null and coalesce(p_pin,'') = lpad(p_staff, 4, '0')) then
    delete from public.ajl_login_fails where key = k;
    return jsonb_build_object('ok', true, 'token', public.ajl_new_session(p_staff), 'staff_id', p_staff);
  end if;
  perform public.ajl_register_fail(k);
  return jsonb_build_object('ok', false, 'error', 'bad');
end $$;

-- ── Admin нууц үгээр нэвтрэх ─────────────────────────────────────────────────
create or replace function public.ajl_admin_login(p_pw text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare m int; h text; aid text;
begin
  m := public.ajl_check_lock('admin');
  if m > 0 then return jsonb_build_object('ok', false, 'error', 'locked', 'minutes', m); end if;
  select hash into h from public.ajl_secrets where kind = 'admin' and staff_id = '';
  if h is null or crypt(coalesce(p_pw,''), h) <> h then
    perform public.ajl_register_fail('admin');
    return jsonb_build_object('ok', false, 'error', 'bad');
  end if;
  select s->>'id' into aid from jsonb_array_elements(coalesce(public.ajl_main()->'staff','[]'::jsonb)) s
    where (s->>'isAdmin')::boolean is true limit 1;
  if aid is null then return jsonb_build_object('ok', false, 'error', 'noadmin'); end if;
  delete from public.ajl_login_fails where key = 'admin';
  return jsonb_build_object('ok', true, 'token', public.ajl_new_session(aid), 'staff_id', aid);
end $$;

-- ── Түлхүүр хүчинтэй эсэх (сайт нээгдэх бүрт; хугацааг 60 хоногоор сунгана) ──
create or replace function public.ajl_whoami() returns text
language plpgsql security definer set search_path = public as $$
declare sid text := public.ajl_session_staff();
begin
  if sid is not null then
    update public.ajl_sessions set expires_at = now() + interval '60 days'
    where token = current_setting('request.headers', true)::json->>'x-ajl-session';
  end if;
  return sid;
end $$;

create or replace function public.ajl_logout() returns void
language sql security definer set search_path = public as $$
  delete from public.ajl_sessions
  where token = current_setting('request.headers', true)::json->>'x-ajl-session'
$$;

-- ── Өөрийн кодыг солих ───────────────────────────────────────────────────────
create or replace function public.ajl_change_pin(p_old text, p_new text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare sid text := public.ajl_session_staff(); h text;
begin
  if sid is null then return jsonb_build_object('ok', false, 'error', 'nosession'); end if;
  if length(coalesce(trim(p_new),'')) < 4 then return jsonb_build_object('ok', false, 'error', 'short'); end if;
  select hash into h from public.ajl_secrets where kind = 'pin' and staff_id = sid;
  if not ((h is not null and crypt(coalesce(p_old,''), h) = h) or (h is null and coalesce(p_old,'') = lpad(sid, 4, '0'))) then
    return jsonb_build_object('ok', false, 'error', 'bad');
  end if;
  insert into public.ajl_secrets(kind, staff_id, hash) values ('pin', sid, crypt(trim(p_new), gen_salt('bf')))
  on conflict (kind, staff_id) do update set hash = excluded.hash, updated_at = now();
  return jsonb_build_object('ok', true);
end $$;

-- ── Admin: ажилтны код тохируулах ─────────────────────────────────────────────
create or replace function public.ajl_admin_set_pin(p_staff text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare sid text := public.ajl_session_staff();
begin
  if sid is null or not public.ajl_is_admin(sid) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  if length(coalesce(trim(p_pin),'')) < 4 then return jsonb_build_object('ok', false, 'error', 'short'); end if;
  insert into public.ajl_secrets(kind, staff_id, hash) values ('pin', p_staff, crypt(trim(p_pin), gen_salt('bf')))
  on conflict (kind, staff_id) do update set hash = excluded.hash, updated_at = now();
  return jsonb_build_object('ok', true);
end $$;

-- ── Admin: Admin нууц үг солих ───────────────────────────────────────────────
create or replace function public.ajl_admin_set_password(p_pw text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare sid text := public.ajl_session_staff();
begin
  if sid is null or not public.ajl_is_admin(sid) then return jsonb_build_object('ok', false, 'error', 'denied'); end if;
  if length(coalesce(trim(p_pw),'')) < 6 then return jsonb_build_object('ok', false, 'error', 'short'); end if;
  insert into public.ajl_secrets(kind, staff_id, hash) values ('admin', '', crypt(trim(p_pw), gen_salt('bf')))
  on conflict (kind, staff_id) do update set hash = excluded.hash, updated_at = now();
  return jsonb_build_object('ok', true);
end $$;

-- ── Сүүлд хэзээ өөрчлөгдсөн (өөр компьютерын өөрчлөлтийг мэдэх) ─────────────
create or replace function public.ajl_main_stamp() returns timestamptz
language sql stable security definer set search_path = public as $$
  select case when public.ajl_session_ok() then (select updated_at from public.app_data where id = 'main') end
$$;

-- Гаднаас дуудаж болох нь ЗӨВХӨН эдгээр
revoke all on function public.ajl_main(), public.ajl_is_admin(text) from public, anon, authenticated;
grant execute on function
  public.ajl_staff_list(), public.ajl_login(text, text), public.ajl_admin_login(text),
  public.ajl_whoami(), public.ajl_logout(), public.ajl_change_pin(text, text),
  public.ajl_admin_set_pin(text, text), public.ajl_admin_set_password(text), public.ajl_main_stamp(),
  public.ajl_session_ok(), public.ajl_session_staff()
to anon, authenticated;

-- Шалгалт: хэдэн ажилтны код хадгалагдсан бэ
select kind, count(*) from public.ajl_secrets group by kind;
