-- ============================================================================
-- АЖЛЫН БҮРТГЭЛ — НУУЦЛАЛ, 2-р ХЭСЭГ (түгжээ)
-- 1-р хэсэг ажилласны ДАРАА, шинэ сайт тавигдах үед ажиллуулна.
-- Үүний дараа: нэвтрээгүй хэн ч өгөгдлийг уншиж, өөрчилж чадахгүй.
-- ============================================================================

-- 1) Сүүлийн үеийн код/нууц үгийн өөрчлөлтийг дахин хэшлэж авна
select public.ajl_harvest_secrets();

-- 2) Хадгалах бүрт: код, Admin нууц үгийг өгөгдлөөс хасна; ажилтны жагсаалтыг
--    хоосноор дарж бичихээс, Admin биш хүн Admin эрх өөртөө өгөхөөс сэргийлнэ
create or replace function public.ajl_app_data_guard() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  d jsonb := NEW.data::jsonb;
  old_staff jsonb;
  new_staff jsonb := '[]'::jsonb;
  st jsonb; o jsonb; sid text; can_admin boolean;
begin
  if d is null or jsonb_typeof(d) <> 'object' then return NEW; end if;
  d := d - 'adminPassword';
  if jsonb_typeof(d->'staff') = 'array' then
    if TG_OP = 'UPDATE' and NEW.id = 'main' then old_staff := OLD.data::jsonb->'staff'; end if;
    if jsonb_array_length(d->'staff') = 0 and old_staff is not null and jsonb_array_length(old_staff) > 0 then
      d := jsonb_set(d, '{staff}', old_staff);
    end if;
    sid := public.ajl_session_staff();
    can_admin := sid is null  -- серверийн өөрийн үйлдэл (SQL Editor гэх мэт)
      or old_staff is null
      or not exists (select 1 from jsonb_array_elements(old_staff) x where (x->>'isAdmin')::boolean is true)
      or exists (select 1 from jsonb_array_elements(old_staff) x where x->>'id' = sid and (x->>'isAdmin')::boolean is true);
    for st in select * from jsonb_array_elements(d->'staff') loop
      st := st - 'pin';
      if not can_admin then
        o := null;
        select x into o from jsonb_array_elements(old_staff) x where x->>'id' = st->>'id' limit 1;
        st := jsonb_set(st, '{isAdmin}', coalesce(o->'isAdmin', 'false'::jsonb));
      end if;
      new_staff := new_staff || jsonb_build_array(st);
    end loop;
    d := jsonb_set(d, '{staff}', new_staff);
  end if;
  NEW.data := d;
  return NEW;
end $$;
revoke all on function public.ajl_app_data_guard() from public, anon, authenticated;

drop trigger if exists ajl_app_data_guard on public.app_data;
create trigger ajl_app_data_guard before insert or update on public.app_data
  for each row execute function public.ajl_app_data_guard();

-- 3) Одоо байгаа бүх мөрөөс (main, нөөцүүд) код, нууц үгийг цэвэрлэнэ
update public.app_data set data = data;

-- 4) Хуучин "бүгдэд нээлттэй" дүрмүүдийг устгаад, зөвхөн нэвтэрсэн хүнд зөвшөөрнө
do $$ declare p record; begin
  for p in select policyname from pg_policies where schemaname = 'public' and tablename = 'app_data' loop
    execute format('drop policy %I on public.app_data', p.policyname);
  end loop;
end $$;
alter table public.app_data enable row level security;
create policy ajl_logged_in on public.app_data for all to anon, authenticated
  using (public.ajl_session_ok()) with check (public.ajl_session_ok());

-- 5) Шууд дамжуулалтыг (realtime) хаана — шинэ сайт өөрөө 20 секунд тутам шалгана
do $$ begin
  alter publication supabase_realtime drop table public.app_data;
exception when others then null; end $$;

-- 6) ШАЛГАЛТ: нэвтрээгүй хүн юу харах вэ (0 гарах ёстой)
set role anon;
select count(*) as nevtreegui_hun_harah_mor from public.app_data;
reset role;
select count(*) as kod_uldsen_mor from public.app_data
where data::text like '%"pin"%' or data::text like '%adminPassword%';
