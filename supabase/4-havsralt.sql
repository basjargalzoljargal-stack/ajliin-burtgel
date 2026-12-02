-- ============================================================================
-- АЖЛЫН БҮРТГЭЛ — ХАВСРАЛТ ФАЙЛ (v166)
-- A хэсэг: "хэн ч бүгдийг" гэсэн хуучин дүрмийг "зөвхөн нэвтэрсэн хүн" болгоно.
-- B хэсэг: шинэ сайт (v166) тавигдсаны ДАРАА сангаа нууц (private) болгоно.
-- ============================================================================

-- A
do $$ declare p record; begin
  for p in select policyname from pg_policies
           where schemaname = 'storage' and tablename = 'objects'
             and (coalesce(qual,'') like '%attachments%' or coalesce(with_check,'') like '%attachments%') loop
    execute format('drop policy %I on storage.objects', p.policyname);
  end loop;
end $$;
create policy ajl_att_select on storage.objects for select to anon, authenticated
  using (bucket_id = 'attachments' and public.ajl_session_ok());
create policy ajl_att_insert on storage.objects for insert to anon, authenticated
  with check (bucket_id = 'attachments' and public.ajl_session_ok());
create policy ajl_att_update on storage.objects for update to anon, authenticated
  using (bucket_id = 'attachments' and public.ajl_session_ok())
  with check (bucket_id = 'attachments' and public.ajl_session_ok());
create policy ajl_att_delete on storage.objects for delete to anon, authenticated
  using (bucket_id = 'attachments' and public.ajl_session_ok());

-- B (шинэ сайт тавигдсаны дараа)
-- update storage.buckets set public = false where id = 'attachments';
