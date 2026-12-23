-- استمارة زيارة أخصائي الأنظمة المدرسية — مخطط Supabase
-- الصلاحيات مفروضة هنا في قاعدة البيانات (RLS)، لا في الواجهة فقط.
-- المدير يرى الكل، وكل مشرف يرى زياراته فقط، والتعديل/الحذف خلال 5 أيام من أول حفظ.

create extension if not exists pgcrypto;

-- حسابات المستخدمين وأدوارهم
create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  email text not null unique,
  full_name text not null default '',
  role text not null default 'supervisor' check (role in ('admin', 'supervisor')),
  is_active boolean not null default false, -- الحسابات الجديدة غير مفعّلة حتى يفعّلها المدير
  created_at timestamptz not null default now()
);

-- البيانات الأساسية المشتركة (المدارس والأخصائيون) المستوردة من Excel
create table if not exists public.reference_records (
  id uuid primary key default gen_random_uuid(),
  kind text not null check (kind in ('school', 'specialist')),
  external_key text not null,
  data jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (kind, external_key)
);

-- الزيارات: form_data يحمل كل حقول الاستمارة، والنتيجة أعمدة مستقلة للتقارير
create table if not exists public.visits (
  id uuid primary key default gen_random_uuid(),
  supervisor_id uuid not null default auth.uid() references public.profiles (id),
  school_name text not null default '',
  specialist_name text not null default '',
  visit_date date,
  form_data jsonb not null default '{}'::jsonb,
  total_score numeric,
  percentage numeric,
  rating text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists visits_supervisor_idx on public.visits (supervisor_id, created_at desc);
create index if not exists visits_school_idx on public.visits (school_name);

-- هل المستخدم الحالي مدير نشط؟
create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin' and is_active
  );
$$;

-- هل المستخدم الحالي مشرف/مدير نشط؟
create or replace function public.is_active_user()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and is_active
  );
$$;

-- منع تغيير مالك الزيارة أو تاريخ أول حفظ، وتحديث updated_at
create or replace function public.guard_visit_update()
returns trigger
language plpgsql
as $$
begin
  new.supervisor_id := old.supervisor_id;
  new.created_at := old.created_at;
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists visits_guard_update on public.visits;
create trigger visits_guard_update
  before update on public.visits
  for each row execute function public.guard_visit_update();

alter table public.profiles enable row level security;
alter table public.reference_records enable row level security;
alter table public.visits enable row level security;

-- profiles: كل مستخدم يرى ملفه، والمدير يرى الكل ويدير الأدوار
drop policy if exists profiles_select on public.profiles;
create policy profiles_select on public.profiles
  for select using (id = auth.uid() or public.is_admin());

drop policy if exists profiles_admin_write on public.profiles;
create policy profiles_admin_write on public.profiles
  for all using (public.is_admin()) with check (public.is_admin());

-- reference_records: قراءة لكل مستخدم نشط، والكتابة/الاستيراد للمدير فقط
drop policy if exists reference_select on public.reference_records;
create policy reference_select on public.reference_records
  for select using (public.is_active_user());

drop policy if exists reference_admin_write on public.reference_records;
create policy reference_admin_write on public.reference_records
  for all using (public.is_admin()) with check (public.is_admin());

-- visits: المدير يرى الكل، والمشرف يرى زياراته فقط
drop policy if exists visits_select on public.visits;
create policy visits_select on public.visits
  for select using (
    public.is_admin()
    or (supervisor_id = auth.uid() and public.is_active_user())
  );

-- الإنشاء باسم المستخدم نفسه فقط
drop policy if exists visits_insert on public.visits;
create policy visits_insert on public.visits
  for insert with check (supervisor_id = auth.uid() and public.is_active_user());

-- التعديل: صاحب الزيارة خلال 5 أيام من أول حفظ فقط (المدير لا يتجاوز القفل)
drop policy if exists visits_update on public.visits;
create policy visits_update on public.visits
  for update
  using (supervisor_id = auth.uid() and public.is_active_user() and created_at > now() - interval '5 days')
  with check (supervisor_id = auth.uid() and public.is_active_user() and created_at > now() - interval '5 days');

-- الحذف: نفس قاعدة الخمسة أيام
drop policy if exists visits_delete on public.visits;
create policy visits_delete on public.visits
  for delete
  using (supervisor_id = auth.uid() and public.is_active_user() and created_at > now() - interval '5 days');

-- إنشاء ملف شخصي تلقائيًا عند تسجيل أي مستخدم جديد
-- (دوره مشرف وغير مفعّل افتراضيًا، حتى يفعّله المدير من قسم إدارة المشرفين؛
--  بذلك لا يستطيع من يسجّل بنفسه استخدام النظام)
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, email, full_name, role, is_active)
  values (new.id, new.email, coalesce(new.raw_user_meta_data->>'full_name', ''), 'supervisor', false)
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- صلاحيات Data API للمستخدمين المسجلين (RLS أعلاه هي التي تحدد ما يراه كل واحد)
grant select, insert, update, delete on public.profiles to authenticated;
grant select, insert, update, delete on public.reference_records to authenticated;
grant select, insert, update, delete on public.visits to authenticated;

-- بعد تسجيل ناصر أول مرة، يُرقّى حسابه إلى مدير بتنفيذ السطر التالي مرة واحدة
-- مع استبدال البريد ببريده الفعلي (لا يُنفذ كما هو):
-- update public.profiles set role = 'admin' where email = 'ADMIN_EMAIL_HERE';

-- ========== الحزمة الاحترافية: صلاحيات متدرجة واعتماد ونشاط ومرفقات ==========
-- ========== 1) profiles: أدوار متدرجة وفريق وهدف شهري ==========
alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles add constraint profiles_role_check
  check (role in ('admin', 'senior', 'supervisor'));
alter table public.profiles add column if not exists team_lead_id uuid references public.profiles (id) on delete set null;
alter table public.profiles add column if not exists monthly_target integer check (monthly_target is null or monthly_target >= 0);
-- الحسابات الجديدة غير مفعّلة حتى يفعّلها المدير (أمان التسجيل العام)
alter table public.profiles alter column is_active set default false;

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, full_name, role, is_active)
  values (new.id, new.email, coalesce(new.raw_user_meta_data->>'full_name', ''), 'supervisor', false)
  on conflict (id) do nothing;
  return new;
end; $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- دوال مساعدة للصلاحيات
create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles
    where id = auth.uid() and role = 'admin' and is_active); $$;
create or replace function public.is_active_user() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles
    where id = auth.uid() and is_active); $$;
-- هل المستخدم الحالي مشرف أول نشط على صاحب هذه الزيارة؟
create or replace function public.is_team_lead_of(owner uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.profiles me
    join public.profiles member on member.team_lead_id = me.id
    where me.id = auth.uid() and me.role = 'senior' and me.is_active
      and member.id = owner); $$;

-- profiles: نفسه، أو المدير، أو مشرفه الأول
drop policy if exists profiles_select on public.profiles;
create policy profiles_select on public.profiles for select using (
  id = auth.uid() or public.is_admin() or public.is_team_lead_of(id));
drop policy if exists profiles_admin_write on public.profiles;
create policy profiles_admin_write on public.profiles for all
  using (public.is_admin()) with check (public.is_admin());

-- ========== 2) visits: اعتماد وقفل وفتح استثنائي ==========
alter table public.visits add column if not exists status text not null default 'draft'
  check (status in ('draft', 'submitted', 'approved'));
alter table public.visits add column if not exists approved_by uuid references public.profiles (id);
alter table public.visits add column if not exists approved_at timestamptz;
alter table public.visits add column if not exists admin_comment text;
alter table public.visits add column if not exists unlock_until timestamptz;

-- حارس التحديث: لا تغيير للمالك/تاريخ الحفظ، والمدير (غير المالك) يغيّر
-- فقط الاعتماد والتعليق والفتح الاستثنائي، لا محتوى الزيارة
create or replace function public.guard_visit_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.supervisor_id := old.supervisor_id;
  new.created_at := old.created_at;
  new.updated_at := now();
  if auth.uid() is not null and not public.is_admin() then
    -- غير الأدمن لا يغيّر الاعتماد أو الفتح الاستثنائي أو تعليق المدير
    new.status := old.status;
    new.approved_by := old.approved_by;
    new.approved_at := old.approved_at;
    new.admin_comment := old.admin_comment;
    new.unlock_until := old.unlock_until;
  end if;
  if auth.uid() is not null and auth.uid() <> old.supervisor_id then
    new.form_data := old.form_data;
    new.school_name := old.school_name;
    new.specialist_name := old.specialist_name;
    new.visit_date := old.visit_date;
    new.total_score := old.total_score;
    new.percentage := old.percentage;
    new.rating := old.rating;
  end if;
  return new;
end; $$;
drop trigger if exists visits_guard_update on public.visits;
create trigger visits_guard_update before update on public.visits
  for each row execute function public.guard_visit_update();

-- القراءة: المدير الكل، المشرف زياراته إن كان نشطًا، المشرف الأول فريقه قراءة فقط
drop policy if exists visits_select on public.visits;
create policy visits_select on public.visits for select using (
  public.is_admin()
  or (supervisor_id = auth.uid() and public.is_active_user())
  or public.is_team_lead_of(supervisor_id));
drop policy if exists visits_insert on public.visits;
create policy visits_insert on public.visits for insert
  with check (supervisor_id = auth.uid() and public.is_active_user());
-- التعديل لصاحبها النشط: خلال 5 أيام وغير معتمدة، أو أثناء فتح استثنائي سارٍ
drop policy if exists visits_update on public.visits;
create policy visits_update on public.visits for update
  using (supervisor_id = auth.uid() and public.is_active_user() and (
    (status <> 'approved' and created_at > now() - interval '5 days')
    or (unlock_until is not null and unlock_until > now())))
  with check (supervisor_id = auth.uid() and public.is_active_user());
-- المدير: اعتماد/تعليق/فتح فقط (الحارس أعلاه يمنع تغيير المحتوى)
drop policy if exists visits_admin_update on public.visits;
create policy visits_admin_update on public.visits for update
  using (public.is_admin()) with check (public.is_admin());
drop policy if exists visits_delete on public.visits;
create policy visits_delete on public.visits for delete
  using (supervisor_id = auth.uid() and public.is_active_user()
    and status <> 'approved' and created_at > now() - interval '5 days');

-- البيانات الأساسية: قراءة للنشطين، كتابة للمدير
drop policy if exists reference_select on public.reference_records;
create policy reference_select on public.reference_records for select
  using (public.is_active_user());
drop policy if exists reference_admin_write on public.reference_records;
create policy reference_admin_write on public.reference_records for all
  using (public.is_admin()) with check (public.is_admin());

-- ========== 3) مدارس مسندة لكل مشرف ==========
create table if not exists public.supervisor_schools (
  supervisor_id uuid not null references public.profiles (id) on delete cascade,
  school_key text not null,
  school_name text not null default '',
  created_at timestamptz not null default now(),
  primary key (supervisor_id, school_key)
);
alter table public.supervisor_schools enable row level security;
-- ربط المشرف بالمدارس: للأدمن أو صاحب صلاحية linkSupervisorSchools فقط (step20)
create or replace function public.can_link_supervisor_schools()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and is_active
    and (role = 'admin' or coalesce((permissions ->> 'linkSupervisorSchools')::boolean, false))); $$;
drop policy if exists sup_schools_select on public.supervisor_schools;
create policy sup_schools_select on public.supervisor_schools for select using (
  public.can_link_supervisor_schools() or supervisor_id = auth.uid() or public.is_team_lead_of(supervisor_id));
drop policy if exists sup_schools_admin_write on public.supervisor_schools;
create policy sup_schools_admin_write on public.supervisor_schools for all
  using (public.can_link_supervisor_schools()) with check (public.can_link_supervisor_schools());
grant select, insert, update, delete on public.supervisor_schools to authenticated;

-- ========== 4) طلبات فتح الزيارات المقفلة ==========
create table if not exists public.unlock_requests (
  id uuid primary key default gen_random_uuid(),
  visit_id uuid not null references public.visits (id) on delete cascade,
  requested_by uuid not null default auth.uid() references public.profiles (id),
  reason text not null,
  status text not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  decided_by uuid references public.profiles (id),
  decided_at timestamptz,
  created_at timestamptz not null default now()
);
alter table public.unlock_requests enable row level security;
drop policy if exists unlock_select on public.unlock_requests;
create policy unlock_select on public.unlock_requests for select using (
  public.is_admin() or requested_by = auth.uid());
drop policy if exists unlock_insert on public.unlock_requests;
create policy unlock_insert on public.unlock_requests for insert with check (
  requested_by = auth.uid() and public.is_active_user()
  and exists (select 1 from public.visits v
    where v.id = visit_id and v.supervisor_id = auth.uid()));
drop policy if exists unlock_admin_update on public.unlock_requests;
create policy unlock_admin_update on public.unlock_requests for update
  using (public.is_admin()) with check (public.is_admin());
grant select, insert, update on public.unlock_requests to authenticated;

-- ========== 5) سجل النشاط ==========
create table if not exists public.activity_log (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references public.profiles (id),
  action text not null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists activity_log_created_idx on public.activity_log (created_at desc);
alter table public.activity_log enable row level security;
drop policy if exists activity_insert on public.activity_log;
create policy activity_insert on public.activity_log for insert
  with check (user_id = auth.uid() and public.is_active_user());
drop policy if exists activity_select on public.activity_log;
create policy activity_select on public.activity_log for select using (
  public.is_admin() or user_id = auth.uid());
grant select, insert on public.activity_log to authenticated;

-- ========== 6) مخزن مرفقات الشواهد (خاص) ==========
-- المسار: <visit_id>/<اسم الملف> — القراءة للمالك والمدير والمشرف الأول،
-- والرفع/الحذف لصاحب الزيارة النشط ضمن مهلة التعديل أو الفتح الاستثنائي
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('visit-evidence', 'visit-evidence', false, 10485760,
  array['image/png','image/jpeg','image/webp','image/gif','application/pdf'])
on conflict (id) do update set public = false,
  file_size_limit = 10485760,
  allowed_mime_types = array['image/png','image/jpeg','image/webp','image/gif','application/pdf'];

drop policy if exists evidence_select on storage.objects;
create policy evidence_select on storage.objects for select using (
  bucket_id = 'visit-evidence' and exists (
    select 1 from public.visits v
    where v.id::text = (storage.foldername(name))[1]
      and (public.is_admin() or v.supervisor_id = auth.uid()
           or public.is_team_lead_of(v.supervisor_id))));
drop policy if exists evidence_insert on storage.objects;
create policy evidence_insert on storage.objects for insert with check (
  bucket_id = 'visit-evidence' and public.is_active_user() and exists (
    select 1 from public.visits v
    where v.id::text = (storage.foldername(name))[1]
      and v.supervisor_id = auth.uid()
      and ((v.status <> 'approved' and v.created_at > now() - interval '5 days')
           or (v.unlock_until is not null and v.unlock_until > now()))));
drop policy if exists evidence_delete on storage.objects;
create policy evidence_delete on storage.objects for delete using (
  bucket_id = 'visit-evidence' and public.is_active_user() and exists (
    select 1 from public.visits v
    where v.id::text = (storage.foldername(name))[1]
      and v.supervisor_id = auth.uid()
      and ((v.status <> 'approved' and v.created_at > now() - interval '5 days')
           or (v.unlock_until is not null and v.unlock_until > now()))));

-- بعد إنشاء حساب المدير، رقِّه مرة واحدة (مع بريده الفعلي):
-- update public.profiles set role = 'admin', is_active = true where email = 'ADMIN_EMAIL_HERE';

-- ========== 7) بيانات الدخول: هاتف واتساب وإلزام تغيير كلمة المرور المؤقتة ==========
alter table public.profiles add column if not exists phone text;
alter table public.profiles add column if not exists must_change_password boolean not null default false;

-- المستخدم يحدّث ملفه لغرض إلغاء must_change_password بعد تغيير كلمة مروره،
-- والحارس يمنع غير المدير من تغيير أي حقل آخر في ملفه أو ملف غيره.
drop policy if exists profiles_self_update on public.profiles;
create policy profiles_self_update on public.profiles for update
  using (id = auth.uid()) with check (id = auth.uid());

create or replace function public.guard_profile_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is not null and not public.is_admin() then
    if auth.uid() <> old.id then
      raise exception 'لا يمكنك تعديل ملف مستخدم آخر';
    end if;
    new.id := old.id;
    new.email := old.email;
    new.full_name := old.full_name;
    new.role := old.role;
    new.is_active := old.is_active;
    new.created_at := old.created_at;
    new.phone := old.phone;
    new.team_lead_id := old.team_lead_id;
    new.monthly_target := old.monthly_target;
  end if;
  return new;
end; $$;

drop trigger if exists profiles_guard_update on public.profiles;
create trigger profiles_guard_update
  before update on public.profiles
  for each row execute function public.guard_profile_update();

-- ========== 8) حذف الأدمن دائمًا + إشعارات النظام (step13) ==========
-- الأدمن يحذف أي زيارة في جميع الأوقات (حتى المعتمدة/المقفلة)،
-- والمشرف صاحب الزيارة ضمن فترة السماحية فقط (5 أيام غير معتمدة، أو فتح استثنائي سارٍ)
drop policy if exists visits_delete on public.visits;
create policy visits_delete on public.visits for delete
  using (
    public.is_admin()
    or (supervisor_id = auth.uid() and public.is_active_user() and (
      (status <> 'approved' and created_at > now() - interval '5 days')
      or (unlock_until is not null and unlock_until > now())))
  );

-- إشعارات داخل النظام عند حذف/تعديل/اعتماد زيارة (للمدير وصاحب الزيارة)،
-- تبقى بعد حذف الزيارة (visit_id بدون مفتاح خارجي)
create table if not exists public.notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles (id) on delete cascade,
  actor_id uuid references public.profiles (id) on delete set null,
  actor_name text not null default '',
  event_type text not null,
  visit_id uuid,
  school_name text not null default '',
  specialist_name text not null default '',
  details jsonb not null default '{}'::jsonb,
  is_read boolean not null default false,
  created_at timestamptz not null default now()
);
create index if not exists notifications_user_idx
  on public.notifications (user_id, created_at desc);
alter table public.notifications enable row level security;
drop policy if exists notifications_select on public.notifications;
create policy notifications_select on public.notifications for select
  using (user_id = auth.uid() or public.is_admin());
drop policy if exists notifications_insert on public.notifications;
create policy notifications_insert on public.notifications for insert
  with check (actor_id = auth.uid() and public.is_active_user());
drop policy if exists notifications_update on public.notifications;
create policy notifications_update on public.notifications for update
  using (user_id = auth.uid()) with check (user_id = auth.uid());
grant select, insert, update on public.notifications to authenticated;


-- ========== 9) إلغاء الاعتماد للأدمن فقط (مدمج في step13) ==========
-- الأدمن يحدّث حالة الاعتماد/الفتح الاستثنائي لأي زيارة (اعتماد أو إلغاء اعتماد)،
-- والحارس guard_visit_update يمنعه من تغيير محتوى زيارة غيره.
-- (السياسة والحارس معرّفان في القسم 2 أعلاه؛ إعادة تأكيدهما هنا لتوثيق الميزة)
drop policy if exists visits_admin_update on public.visits;
create policy visits_admin_update on public.visits for update
  using (public.is_admin()) with check (public.is_admin());

-- ========== 10) لوحة تحكم الأدمن (مدمج في step13) ==========
-- 4) لوحة تحكم الأدمن: بنية الاستمارة والإعدادات + سلة محذوفات + منع التكرار
create table if not exists public.form_config (
  id int primary key check (id = 1),
  config jsonb not null default '{}'::jsonb,
  version int not null default 0,
  updated_by uuid references public.profiles (id),
  updated_at timestamptz not null default now()
);
alter table public.form_config enable row level security;
drop policy if exists form_config_select on public.form_config;
create policy form_config_select on public.form_config for select
  using (public.is_active_user() or public.is_admin());
drop policy if exists form_config_admin_write on public.form_config;
create policy form_config_admin_write on public.form_config for all
  using (public.is_admin()) with check (public.is_admin());
grant select, insert, update on public.form_config to authenticated;

create table if not exists public.form_config_history (
  id uuid primary key default gen_random_uuid(),
  config jsonb not null,
  version int not null,
  note text not null default '',
  updated_by uuid references public.profiles (id),
  created_at timestamptz not null default now()
);
alter table public.form_config_history enable row level security;
drop policy if exists form_config_history_admin on public.form_config_history;
create policy form_config_history_admin on public.form_config_history for all
  using (public.is_admin()) with check (public.is_admin());
grant select, insert on public.form_config_history to authenticated;

-- مدة السماحية من إعدادات الأدمن (افتراضي 5 أيام)
create or replace function public.grace_interval() returns interval
language sql stable security definer set search_path = public as $$
  select make_interval(days => coalesce(
    nullif((select config->'settings'->>'graceDays' from public.form_config where id = 1), '')::int, 5));
$$;

-- حذف ناعم: سلة محذوفات
alter table public.visits add column if not exists deleted_at timestamptz;
alter table public.visits add column if not exists deleted_by uuid references public.profiles (id);

-- القراءة: غير الأدمن لا يرى المحذوفة؛ الأدمن يرى الكل (للسلة)
drop policy if exists visits_select on public.visits;
create policy visits_select on public.visits for select using (
  public.is_admin()
  or (deleted_at is null and supervisor_id = auth.uid() and public.is_active_user())
  or (deleted_at is null and public.is_team_lead_of(supervisor_id)));

-- التعديل لصاحبها ضمن مدة السماحية من الإعدادات (يشمل الحذف الناعم)، أو فتح استثنائي
drop policy if exists visits_update on public.visits;
create policy visits_update on public.visits for update
  using (supervisor_id = auth.uid() and public.is_active_user() and (
    (status <> 'approved' and created_at > now() - public.grace_interval())
    or (unlock_until is not null and unlock_until > now())))
  with check (supervisor_id = auth.uid() and public.is_active_user());

-- الحذف النهائي للأدمن فقط (من سلة المحذوفات)
drop policy if exists visits_delete on public.visits;
create policy visits_delete on public.visits for delete using (public.is_admin());

-- الأدمن يستعيد نسخة احتياطية بزيارات مشرفين آخرين
drop policy if exists visits_admin_insert on public.visits;
create policy visits_admin_insert on public.visits for insert
  with check (public.is_admin());

-- حماية الحذف الناعم في الحارس: غير الأدمن لا يستعيد محذوفة ولا يحذف باسم غيره
create or replace function public.guard_visit_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.supervisor_id := old.supervisor_id;
  new.created_at := old.created_at;
  new.updated_at := now();
  if auth.uid() is not null and not public.is_admin() then
    new.status := old.status;
    new.approved_by := old.approved_by;
    new.approved_at := old.approved_at;
    new.admin_comment := old.admin_comment;
    new.unlock_until := old.unlock_until;
    if old.deleted_at is not null then
      new.deleted_at := old.deleted_at;
      new.deleted_by := old.deleted_by;
    elsif new.deleted_at is not null then
      new.deleted_by := auth.uid();
    end if;
  end if;
  if auth.uid() is not null and auth.uid() <> old.supervisor_id then
    new.form_data := old.form_data;
    new.school_name := old.school_name;
    new.specialist_name := old.specialist_name;
    new.visit_date := old.visit_date;
    new.total_score := old.total_score;
    new.percentage := old.percentage;
    new.rating := old.rating;
  end if;
  return new;
end; $$;
drop trigger if exists visits_guard_update on public.visits;
create trigger visits_guard_update before update on public.visits
  for each row execute function public.guard_visit_update();

-- إدارة الإشعارات: حذف للأدمن أو صاحب الإشعار
drop policy if exists notifications_delete on public.notifications;
create policy notifications_delete on public.notifications for delete
  using (public.is_admin() or user_id = auth.uid());
grant delete on public.notifications to authenticated;

-- منع التكرار في البيانات الأساسية (إن وُجدت مكررات حالية يُتخطى الفهرس مع تنبيه)
do $$ begin
  create unique index if not exists reference_specialist_employee_uq
    on public.reference_records ((lower(data->>'employee_number')))
    where kind = 'specialist' and coalesce(data->>'employee_number','') <> '';
exception when others then
  raise notice 'تخطي فهرس الرقم الوظيفي الفريد: توجد مكررات حالية يجب تنظيفها أولًا';
end $$;
do $$ begin
  create unique index if not exists reference_school_name_code_uq
    on public.reference_records ((lower(data->>'school_name')), (coalesce(data->>'school_code','')))
    where kind = 'school' and coalesce(data->>'school_name','') <> '';
exception when others then
  raise notice 'تخطي فهرس المدرسة الفريد: توجد مكررات حالية يجب تنظيفها أولًا';
end $$;

-- ========== 11) المستخدمون والصلاحيات الدقيقة (مدمج في step13) ==========
-- 5) صلاحيات دقيقة لكل مستخدم
alter table public.profiles add column if not exists permissions jsonb not null default '{}'::jsonb;

-- فحص صلاحية: المدير له كل شيء؛ غيره بحسب permissions، وعند غياب المفتاح
-- تُستخدم قوالب الدور الافتراضية نفسها في الواجهة
create or replace function public.has_perm(p text) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((
    select case
      when pr.role = 'admin' then true
      when not pr.is_active then false
      when pr.permissions ? p then (pr.permissions->>p)::boolean
      when pr.role = 'senior' then p in ('createVisit','editOwn','deleteOwn','viewTeam',
        'exportExcel','sharePdf','specialistEmail','activityLog')
      else p in ('createVisit','editOwn','deleteOwn','exportExcel','sharePdf','specialistEmail')
    end
    from public.profiles pr where pr.id = auth.uid()), false);
$$;

-- حارس الملف الشخصي: غير الأدمن (ومن لا يملك إدارة المستخدمين) لا يغيّر
-- دوره أو حالته أو صلاحياته أو هدفه أو مشرفه الأول
create or replace function public.guard_profile_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is not null and not public.has_perm('manageUsers') then
    if auth.uid() <> old.id then
      raise exception 'لا يمكنك تعديل ملف مستخدم آخر';
    end if;
    new.id := old.id;
    new.email := old.email;
    new.full_name := old.full_name;
    new.role := old.role;
    new.is_active := old.is_active;
    new.created_at := old.created_at;
    new.phone := old.phone;
    new.team_lead_id := old.team_lead_id;
    new.monthly_target := old.monthly_target;
    new.permissions := old.permissions;
    -- يُسمح له فقط بإلغاء must_change_password بعد تغيير كلمة مروره
    if new.must_change_password and not old.must_change_password then
      new.must_change_password := old.must_change_password;
    end if;
  end if;
  return new;
end; $$;
drop trigger if exists profiles_guard_update on public.profiles;
create trigger profiles_guard_update before update on public.profiles
  for each row execute function public.guard_profile_update();
drop policy if exists profiles_admin_write on public.profiles;
create policy profiles_admin_write on public.profiles for all
  using (public.has_perm('manageUsers')) with check (public.has_perm('manageUsers'));

-- الزيارات: قراءة كل الزيارات/الفريق بالصلاحية، إنشاء/تعديل بالصلاحية
drop policy if exists visits_select on public.visits;
create policy visits_select on public.visits for select using (
  public.is_admin() or public.has_perm('viewAll') or public.has_perm('trash')
  or (deleted_at is null and supervisor_id = auth.uid() and public.is_active_user())
  or (deleted_at is null and public.has_perm('viewTeam') and public.is_team_lead_of(supervisor_id)));
drop policy if exists visits_insert on public.visits;
create policy visits_insert on public.visits for insert
  with check (supervisor_id = auth.uid() and public.is_active_user() and public.has_perm('createVisit'));
drop policy if exists visits_update on public.visits;
create policy visits_update on public.visits for update
  using (supervisor_id = auth.uid() and public.is_active_user() and public.has_perm('editOwn') and (
    (status <> 'approved' and created_at > now() - public.grace_interval())
    or (unlock_until is not null and unlock_until > now())))
  with check (supervisor_id = auth.uid() and public.is_active_user());
drop policy if exists visits_admin_update on public.visits;
create policy visits_admin_update on public.visits for update
  using (public.is_admin() or public.has_perm('approve') or public.has_perm('unapprove')
         or public.has_perm('deleteAny') or public.has_perm('trash') or public.has_perm('manageUsers'))
  with check (public.is_admin() or public.has_perm('approve') or public.has_perm('unapprove')
         or public.has_perm('deleteAny') or public.has_perm('trash') or public.has_perm('manageUsers'));
drop policy if exists visits_delete on public.visits;
create policy visits_delete on public.visits for delete
  using (public.is_admin() or public.has_perm('trash'));
drop policy if exists visits_admin_insert on public.visits;
create policy visits_admin_insert on public.visits for insert
  with check (public.is_admin() or public.has_perm('backup'));

-- حارس الزيارة مع الصلاحيات: تغيير الحالة/الاعتماد بصلاحيته، ونقل الملكية
-- لإدارة المستخدمين، والمحتوى لصاحبها فقط
create or replace function public.guard_visit_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if not (public.is_admin() or public.has_perm('manageUsers')) then
    new.supervisor_id := old.supervisor_id;
  end if;
  new.created_at := old.created_at;
  new.updated_at := now();
  if auth.uid() is not null and not public.is_admin() then
    if not public.has_perm('approve') and not public.has_perm('unapprove') then
      new.status := old.status;
      new.approved_by := old.approved_by;
      new.approved_at := old.approved_at;
      new.admin_comment := old.admin_comment;
    end if;
    if not public.has_perm('approve') and not public.has_perm('unapprove') then
      new.unlock_until := old.unlock_until;
    end if;
    if old.deleted_at is not null and not public.has_perm('trash') then
      new.deleted_at := old.deleted_at;
      new.deleted_by := old.deleted_by;
    elsif new.deleted_at is not null and old.deleted_at is null
          and auth.uid() = old.supervisor_id and not public.has_perm('deleteOwn')
          and not public.has_perm('deleteAny') then
      new.deleted_at := null;
      new.deleted_by := null;
    elsif new.deleted_at is not null and old.deleted_at is null then
      new.deleted_by := auth.uid();
    end if;
  end if;
  if auth.uid() is not null and auth.uid() <> old.supervisor_id
     and not public.has_perm('manageUsers') then
    new.form_data := old.form_data;
    new.school_name := old.school_name;
    new.specialist_name := old.specialist_name;
    new.visit_date := old.visit_date;
    new.total_score := old.total_score;
    new.percentage := old.percentage;
    new.rating := old.rating;
  end if;
  return new;
end; $$;
drop trigger if exists visits_guard_update on public.visits;
create trigger visits_guard_update before update on public.visits
  for each row execute function public.guard_visit_update();

-- البيانات الأساسية والإعدادات وسجل النشاط بالصلاحية
drop policy if exists reference_admin_write on public.reference_records;
create policy reference_admin_write on public.reference_records for all
  using (public.is_admin() or public.has_perm('referenceEdit'))
  with check (public.is_admin() or public.has_perm('referenceEdit'));
drop policy if exists form_config_admin_write on public.form_config;
create policy form_config_admin_write on public.form_config for all
  using (public.is_admin() or public.has_perm('editConfig'))
  with check (public.is_admin() or public.has_perm('editConfig'));
drop policy if exists form_config_history_admin on public.form_config_history;
create policy form_config_history_admin on public.form_config_history for all
  using (public.is_admin() or public.has_perm('editConfig'))
  with check (public.is_admin() or public.has_perm('editConfig'));
drop policy if exists activity_select on public.activity_log;
create policy activity_select on public.activity_log for select using (
  public.is_admin() or public.has_perm('activityLog') or user_id = auth.uid());

-- ========== 12) حماية الأدمن الرئيسي (مدمج في step13) ==========
-- 6) حماية الأدمن الرئيسي nho2966@gmail.com
alter table public.profiles add column if not exists is_main_admin boolean not null default false;
update public.profiles set is_main_admin = true, role = 'admin', is_active = true
where lower(email) = 'nho2966@gmail.com';

-- لا حذف لصف الأدمن الرئيسي ولا لحساب النفس
drop policy if exists profiles_admin_write on public.profiles;
drop policy if exists profiles_admin_insert on public.profiles;
create policy profiles_admin_insert on public.profiles for insert
  with check (public.has_perm('manageUsers') and not coalesce(is_main_admin,false));
drop policy if exists profiles_admin_update on public.profiles;
create policy profiles_admin_update on public.profiles for update
  using (public.has_perm('manageUsers') or id = auth.uid())
  with check (public.has_perm('manageUsers') or id = auth.uid());
drop policy if exists profiles_admin_delete on public.profiles;
create policy profiles_admin_delete on public.profiles for delete
  using (public.has_perm('manageUsers') and not coalesce(is_main_admin,false) and id <> auth.uid());
drop policy if exists profiles_self_update on public.profiles;

-- الحارس: صف الأدمن الرئيسي لا يعدّله إلا هو نفسه، ولا أحد يمنح نفسه العلم
create or replace function public.guard_profile_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if old.is_main_admin and auth.uid() is not null and auth.uid() <> old.id then
    new.email := old.email;
    new.full_name := old.full_name;
    new.role := old.role;
    new.is_active := old.is_active;
    new.phone := old.phone;
    new.team_lead_id := old.team_lead_id;
    new.monthly_target := old.monthly_target;
    new.permissions := old.permissions;
    new.must_change_password := old.must_change_password;
    new.is_main_admin := old.is_main_admin;
    return new;
  end if;
  if auth.uid() is not null and auth.uid() <> old.id then
    new.is_main_admin := old.is_main_admin;
  end if;
  if auth.uid() is not null and not public.has_perm('manageUsers') then
    if auth.uid() <> old.id then
      raise exception 'لا يمكنك تعديل ملف مستخدم آخر';
    end if;
    new.id := old.id;
    new.email := old.email;
    new.full_name := old.full_name;
    new.role := old.role;
    new.is_active := old.is_active;
    new.created_at := old.created_at;
    new.phone := old.phone;
    new.team_lead_id := old.team_lead_id;
    new.monthly_target := old.monthly_target;
    new.permissions := old.permissions;
    new.is_main_admin := old.is_main_admin;
    if new.must_change_password and not old.must_change_password then
      new.must_change_password := old.must_change_password;
    end if;
  end if;
  return new;
end; $$;
drop trigger if exists profiles_guard_update on public.profiles;
create trigger profiles_guard_update before update on public.profiles
  for each row execute function public.guard_profile_update();

-- زيارات الأدمن الرئيسي لا تُنقل لغيره إلا بفعله هو
create or replace function public.guard_visit_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.supervisor_id is distinct from old.supervisor_id then
    if exists (select 1 from public.profiles p where p.id = old.supervisor_id and p.is_main_admin)
       and auth.uid() is distinct from old.supervisor_id then
      new.supervisor_id := old.supervisor_id;
    elsif not (public.is_admin() or public.has_perm('manageUsers')) then
      new.supervisor_id := old.supervisor_id;
    end if;
  end if;
  new.created_at := old.created_at;
  new.updated_at := now();
  if auth.uid() is not null and not public.is_admin() then
    if not public.has_perm('approve') and not public.has_perm('unapprove') then
      new.status := old.status;
      new.approved_by := old.approved_by;
      new.approved_at := old.approved_at;
      new.admin_comment := old.admin_comment;
      new.unlock_until := old.unlock_until;
    end if;
    if old.deleted_at is not null and not public.has_perm('trash') then
      new.deleted_at := old.deleted_at;
      new.deleted_by := old.deleted_by;
    elsif new.deleted_at is not null and old.deleted_at is null
          and auth.uid() = old.supervisor_id and not public.has_perm('deleteOwn')
          and not public.has_perm('deleteAny') then
      new.deleted_at := null;
      new.deleted_by := null;
    elsif new.deleted_at is not null and old.deleted_at is null then
      new.deleted_by := auth.uid();
    end if;
  end if;
  if auth.uid() is not null and auth.uid() <> old.supervisor_id
     and not public.has_perm('manageUsers') then
    new.form_data := old.form_data;
    new.school_name := old.school_name;
    new.specialist_name := old.specialist_name;
    new.visit_date := old.visit_date;
    new.total_score := old.total_score;
    new.percentage := old.percentage;
    new.rating := old.rating;
  end if;
  return new;
end; $$;
drop trigger if exists visits_guard_update on public.visits;
create trigger visits_guard_update before update on public.visits
  for each row execute function public.guard_visit_update();


-- ===== الاسم الظاهر + الدور المزدوج (step15) =====
-- الخطوة 15: الاسم الظاهر + الدور المزدوج «مشرف + أدمن»
-- آمن لإعادة التشغيل. يُشغَّل مرة واحدة في Supabase ← SQL Editor ← New query ← Run
-- (بعد step14-final-all-in-one.sql الذي شغّله ناصر بنجاح)

-- 1) عمود «يعمل كمشرف أيضًا» للمدير/المشرف الأول
alter table public.profiles add column if not exists also_supervisor boolean not null default false;

-- 2) ناصر: أدمن رئيسي + مشرف فعلي في الوقت نفسه
update public.profiles
set also_supervisor = true, is_main_admin = true, role = 'admin', is_active = true
where lower(email) = 'nho2966@gmail.com';

-- 3) الحارس: يسمح للمستخدم بتعديل اسمه الظاهر بنفسه،
--    ويمنع تغيير also_supervisor إلا من مدير النظام/إدارة المستخدمين،
--    وصف الأدمن الرئيسي لا يعدّله إلا هو نفسه
create or replace function public.guard_profile_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if old.is_main_admin and auth.uid() is not null and auth.uid() <> old.id then
    new.email := old.email;
    new.full_name := old.full_name;
    new.role := old.role;
    new.is_active := old.is_active;
    new.phone := old.phone;
    new.team_lead_id := old.team_lead_id;
    new.monthly_target := old.monthly_target;
    new.permissions := old.permissions;
    new.also_supervisor := old.also_supervisor;
    new.must_change_password := old.must_change_password;
    new.is_main_admin := old.is_main_admin;
    return new;
  end if;
  if auth.uid() is not null and auth.uid() <> old.id then
    new.is_main_admin := old.is_main_admin;
  end if;
  if auth.uid() is not null and not public.has_perm('manageUsers') then
    if auth.uid() <> old.id then
      raise exception 'لا يمكنك تعديل ملف مستخدم آخر';
    end if;
    -- يُسمح للمستخدم بتعديل اسمه الظاهر وكلمة مروره فقط
    new.id := old.id;
    new.email := old.email;
    new.role := old.role;
    new.is_active := old.is_active;
    new.created_at := old.created_at;
    new.phone := old.phone;
    new.team_lead_id := old.team_lead_id;
    new.monthly_target := old.monthly_target;
    new.permissions := old.permissions;
    new.also_supervisor := old.also_supervisor;
    new.is_main_admin := old.is_main_admin;
    if new.must_change_password and not old.must_change_password then
      new.must_change_password := old.must_change_password;
    end if;
  end if;
  return new;
end; $$;
drop trigger if exists profiles_guard_update on public.profiles;
create trigger profiles_guard_update before update on public.profiles
  for each row execute function public.guard_profile_update();

-- تحقق: يجب أن يظهر also_supervisor = true لحساب الأدمن الرئيسي
select email, full_name, role, is_active, is_main_admin, also_supervisor
from public.profiles order by created_at;
-- الخطوة 16: خطة الزيارات (أسبوعية/شهرية) + اعتمادها + تنبيهاتها
-- آمن لإعادة التشغيل. يُشغَّل مرة واحدة في Supabase ← SQL Editor ← New query ← Run
-- (بعد step14-final-all-in-one.sql وstep15-name-dual-role.sql)

-- 1) الجداول
create table if not exists public.visit_plans (
  id uuid primary key default gen_random_uuid(),
  supervisor_id uuid not null references public.profiles (id) on delete cascade,
  period_type text not null check (period_type in ('weekly','monthly','semester','yearly')),
  period_start date not null,
  period_end date not null,
  status text not null default 'draft' check (status in ('draft','pending','approved')),
  approved_by uuid references public.profiles (id) on delete set null,
  approved_at timestamptz,
  submitted_by uuid references public.profiles (id) on delete set null,
  submitted_at timestamptz,
  created_by uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (supervisor_id, period_type, period_start)
);
create table if not exists public.visit_plan_items (
  id uuid primary key default gen_random_uuid(),
  plan_id uuid not null references public.visit_plans (id) on delete cascade,
  supervisor_id uuid not null references public.profiles (id) on delete cascade,
  school_name text not null,
  wilayat text not null default '',
  specialist_name text not null default '',
  visit_date date not null,
  visit_time time,
  goal text not null default '',
  notes text not null default '',
  status text not null default 'planned' check (status in ('planned','done','postponed','cancelled')),
  linked_visit_id uuid references public.visits (id) on delete set null,
  is_adhoc boolean not null default false,
  created_by uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists visit_plan_items_sup_date_idx on public.visit_plan_items (supervisor_id, visit_date);
create index if not exists visit_plan_items_plan_idx on public.visit_plan_items (plan_id);

alter table public.visit_plans add column if not exists submitted_by uuid references public.profiles (id) on delete set null;
alter table public.visit_plans add column if not exists submitted_at timestamptz;
do $$ begin
  alter table public.visit_plans drop constraint if exists visit_plans_status_check;
  alter table public.visit_plans add constraint visit_plans_status_check
    check (status in ('draft','pending','approved'));
exception when others then null; end $$;

-- 2) صلاحيات الخطة في قوالب الأدوار الافتراضية:
--    المشرف الأول يعتمد خطط فريقه افتراضيًا، وإدارة خطط الجميع بصلاحية صريحة
create or replace function public.has_perm(p text) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((
    select case
      when pr.role = 'admin' then true
      when not pr.is_active then false
      when pr.permissions ? p then (pr.permissions->>p)::boolean
      when pr.role = 'senior' then p in ('createVisit','editOwn','deleteOwn','viewTeam',
        'exportExcel','sharePdf','specialistEmail','activityLog','approve_visit_plan')
      else p in ('createVisit','editOwn','deleteOwn','exportExcel','sharePdf','specialistEmail')
    end
    from public.profiles pr where pr.id = auth.uid()), false);
$$;

-- 3) من يرى خطة مشرف معين؟
create or replace function public.can_view_plan(owner uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_active_user() and (
    owner = auth.uid()
    or public.is_admin()
    or public.has_perm('manage_visit_plan')
    or public.has_perm('approve_visit_plan')
    or (public.has_perm('viewTeam') and public.is_team_lead_of(owner)));
$$;
create or replace function public.is_plan_manager() returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_active_user() and (public.is_admin() or public.has_perm('manage_visit_plan'));
$$;
create or replace function public.can_edit_plan(owner uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_active_user() and (
    owner = auth.uid() or public.is_admin() or public.has_perm('manage_visit_plan'));
$$;

-- 4) RLS
alter table public.visit_plans enable row level security;
alter table public.visit_plan_items enable row level security;
drop policy if exists visit_plans_select on public.visit_plans;
create policy visit_plans_select on public.visit_plans for select
  using (public.can_view_plan(supervisor_id));
drop policy if exists visit_plans_insert on public.visit_plans;
create policy visit_plans_insert on public.visit_plans for insert
  with check (public.can_edit_plan(supervisor_id));
drop policy if exists visit_plans_update on public.visit_plans;
create policy visit_plans_update on public.visit_plans for update
  using (public.can_edit_plan(supervisor_id) or public.has_perm('approve_visit_plan'))
  with check (public.can_edit_plan(supervisor_id) or public.has_perm('approve_visit_plan'));
drop policy if exists visit_plans_delete on public.visit_plans;
create policy visit_plans_delete on public.visit_plans for delete
  using (public.can_edit_plan(supervisor_id) and (status = 'draft' or public.is_plan_manager()));

drop policy if exists visit_plan_items_select on public.visit_plan_items;
create policy visit_plan_items_select on public.visit_plan_items for select
  using (public.can_view_plan(supervisor_id));
-- الإضافة فقط في خطة مسودة (المعتمدة مقفلة حتى إلغاء الاعتماد)
drop policy if exists visit_plan_items_insert on public.visit_plan_items;
create policy visit_plan_items_insert on public.visit_plan_items for insert
  with check (public.can_edit_plan(supervisor_id) and exists (
    select 1 from public.visit_plans p
    where p.id = plan_id and p.supervisor_id = supervisor_id
      and (p.status = 'draft' or public.is_plan_manager())));
drop policy if exists visit_plan_items_update on public.visit_plan_items;
create policy visit_plan_items_update on public.visit_plan_items for update
  using (public.can_edit_plan(supervisor_id))
  with check (public.can_edit_plan(supervisor_id));
drop policy if exists visit_plan_items_delete on public.visit_plan_items;
create policy visit_plan_items_delete on public.visit_plan_items for delete
  using (public.can_edit_plan(supervisor_id) and exists (
    select 1 from public.visit_plans p where p.id = plan_id
      and (p.status = 'draft' or public.is_plan_manager())));
grant select, insert, update, delete on public.visit_plans, public.visit_plan_items to authenticated;

-- 5) حارس الخطة: الاعتماد وإلغاؤه بصلاحيته فقط، ولا اعتماد ذاتي لغير الأدمن
create or replace function public.guard_visit_plan_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.supervisor_id := old.supervisor_id;
  new.period_type := old.period_type;
  new.period_start := old.period_start;
  new.period_end := old.period_end;
  new.created_by := old.created_by;
  new.created_at := old.created_at;
  new.updated_at := now();
  if new.status is distinct from old.status then
    if old.status = 'draft' and new.status = 'pending' then
      -- إرسال للاعتماد: صاحب الخطة أو مدير الخطة
      if not public.can_edit_plan(old.supervisor_id) then
        raise exception 'لا يمكنك إرسال خطة مشرف آخر للاعتماد';
      end if;
      new.submitted_by := auth.uid();
      new.submitted_at := now();
      new.approved_by := null;
      new.approved_at := null;
    elsif new.status = 'approved' and old.status in ('draft','pending') then
      if not (public.is_admin() or public.has_perm('approve_visit_plan')) then
        raise exception 'ليست لديك صلاحية اعتماد خطة الزيارات';
      end if;
      new.approved_by := auth.uid();
      new.approved_at := now();
      new.submitted_by := old.submitted_by;
      new.submitted_at := old.submitted_at;
    elsif new.status = 'draft' and old.status in ('pending','approved') then
      -- سحب الإرسال لصاحبها، وإلغاء الاعتماد/الإرجاع لصاحب صلاحية الاعتماد
      if old.status = 'approved'
         and not (public.is_admin() or public.has_perm('approve_visit_plan')) then
        raise exception 'الخطة معتمدة؛ إلغاء الاعتماد للأدمن أو صاحب صلاحية الاعتماد فقط';
      end if;
      if old.status = 'pending'
         and not (public.can_edit_plan(old.supervisor_id)
                  or public.is_admin() or public.has_perm('approve_visit_plan')) then
        raise exception 'لا يمكنك إرجاع هذه الخطة إلى مسودة';
      end if;
      new.approved_by := null;
      new.approved_at := null;
      new.submitted_by := null;
      new.submitted_at := null;
    else
      raise exception 'انتقال حالة غير مسموح لخطة الزيارات';
    end if;
  else
    new.approved_by := old.approved_by;
    new.approved_at := old.approved_at;
    new.submitted_by := old.submitted_by;
    new.submitted_at := old.submitted_at;
  end if;
  return new;
end; $$;
drop trigger if exists visit_plans_guard_update on public.visit_plans;
create trigger visit_plans_guard_update before update on public.visit_plans
  for each row execute function public.guard_visit_plan_update();

-- 6) حارس بنود الخطة: في الخطة المعتمدة لا يُعدَّل إلا حالة التنفيذ والربط بزيارة
create or replace function public.guard_visit_plan_item() returns trigger
language plpgsql security definer set search_path = public as $$
declare plan_status text;
begin
  if tg_op = 'DELETE' then
    select status into plan_status from public.visit_plans where id = old.plan_id;
    if plan_status <> 'draft' and not public.is_plan_manager() then
      raise exception 'الخطة ليست مسودة ومقفلة على المشرف؛ التعديل للأدمن/صاحب صلاحية إدارة الخطة أو بعد إلغاء الاعتماد';
    end if;
    return old;
  end if;
  select status into plan_status from public.visit_plans where id = new.plan_id;
  if tg_op = 'INSERT' then
    if plan_status <> 'draft' and not public.is_plan_manager() then
      raise exception 'الخطة ليست مسودة ومقفلة على المشرف؛ التعديل للأدمن/صاحب صلاحية إدارة الخطة أو بعد إلغاء الاعتماد';
    end if;
    new.created_by := coalesce(new.created_by, auth.uid());
    return new;
  end if;
  new.plan_id := old.plan_id;
  new.supervisor_id := old.supervisor_id;
  new.created_by := old.created_by;
  new.created_at := old.created_at;
  new.updated_at := now();
  if plan_status <> 'draft' and not public.is_plan_manager() then
    -- للمشرف يُسمح فقط بتحديث حالة التنفيذ والربط بالزيارة المنفذة
    new.school_name := old.school_name;
    new.wilayat := old.wilayat;
    new.specialist_name := old.specialist_name;
    new.visit_date := old.visit_date;
    new.visit_time := old.visit_time;
    new.goal := old.goal;
    new.notes := old.notes;
  end if;
  return new;
end; $$;
drop trigger if exists visit_plan_items_guard on public.visit_plan_items;
create trigger visit_plan_items_guard before insert or update or delete on public.visit_plan_items
  for each row execute function public.guard_visit_plan_item();

-- تحقق: يجب أن يظهر الجدولان وعدد سياساتهما
select 'visit_plans' as table_name, count(*) as policies from pg_policies
  where schemaname = 'public' and tablename = 'visit_plans'
union all
select 'visit_plan_items', count(*) from pg_policies
  where schemaname = 'public' and tablename = 'visit_plan_items';


-- ===== الإرسال الآلي PDF بالبريد (step18) =====
-- الخطوة 18: الإرسال الآلي لاستمارة الزيارة PDF بالبريد للأخصائي بعد انتهاء السماحية
-- آمن لإعادة التشغيل. يُشغَّل مرة واحدة في Supabase ← SQL Editor ← New query ← Run
-- (بعد step14 وstep17 اللذين شغّلهما ناصر بنجاح). لا أسرار في هذا الملف.
-- قبل الجدولة: ضع سرّين بنفسك ولا ترسلهما في المحادثة:
--   1) Edge Functions ← Secrets: ‏RESEND_API_KEY وCRON_SECRET (قيمة عشوائية طويلة تختارها)
--   2) SQL Editor: شغّل سطر Vault في دليل الإعداد بنفس قيمة CRON_SECRET

-- 1) أعمدة حالة إرسال التقرير في الزيارة
alter table public.visits add column if not exists report_pdf_path text;
alter table public.visits add column if not exists report_pdf_updated_at timestamptz;
alter table public.visits add column if not exists report_email_to text;
alter table public.visits add column if not exists report_email_status text not null default 'pending';
alter table public.visits add column if not exists report_email_sent_at timestamptz;
alter table public.visits add column if not exists report_email_attempts int not null default 0;
alter table public.visits add column if not exists report_email_error text;
alter table public.visits add column if not exists report_email_next_retry_at timestamptz;
alter table public.visits add column if not exists report_email_resend_id text;
do $$ begin
  alter table public.visits add constraint visits_report_email_status_check
    check (report_email_status in ('pending','sending','sent','failed'));
exception when duplicate_object then null; end $$;
create index if not exists visits_report_email_idx
  on public.visits (report_email_status, report_email_next_retry_at)
  where deleted_at is null and report_pdf_path is not null;

-- 2) Bucket خاص لتقارير PDF (المسار: <supervisor_id>/<visit_id>.pdf)
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('visit-reports', 'visit-reports', false, 10485760, array['application/pdf'])
on conflict (id) do update
  set public = false, file_size_limit = 10485760,
      allowed_mime_types = array['application/pdf'];

drop policy if exists visit_reports_owner_insert on storage.objects;
create policy visit_reports_owner_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'visit-reports' and public.is_active_user()
    and (public.is_admin() or (storage.foldername(name))[1] = auth.uid()::text));
drop policy if exists visit_reports_owner_update on storage.objects;
create policy visit_reports_owner_update on storage.objects for update to authenticated
  using (bucket_id = 'visit-reports' and public.is_active_user()
    and (public.is_admin() or (storage.foldername(name))[1] = auth.uid()::text))
  with check (bucket_id = 'visit-reports' and public.is_active_user()
    and (public.is_admin() or (storage.foldername(name))[1] = auth.uid()::text));
drop policy if exists visit_reports_owner_select on storage.objects;
create policy visit_reports_owner_select on storage.objects for select to authenticated
  using (bucket_id = 'visit-reports' and public.is_active_user()
    and (public.is_admin() or (storage.foldername(name))[1] = auth.uid()::text));
drop policy if exists visit_reports_owner_delete on storage.objects;
create policy visit_reports_owner_delete on storage.objects for delete to authenticated
  using (bucket_id = 'visit-reports' and public.is_admin());

-- 3) الجدولة: pg_cron يستدعي Edge Function كل 15 دقيقة عبر pg_net
create extension if not exists pg_cron;
create extension if not exists pg_net;
do $$
declare
  v_secret text;
  v_url text := 'https://krfpzytyjxwyaulplrrx.supabase.co/functions/v1/hyper-responder';
begin
  select decrypted_secret into v_secret
    from vault.decrypted_secrets where name = 'auto_email_cron_secret' limit 1;
  if v_secret is null then
    raise notice 'لم يُجدول الإرسال بعد: أنشئ سر Vault باسم auto_email_cron_secret بنفس قيمة CRON_SECRET ثم أعد تشغيل هذا الملف.';
    return;
  end if;
  perform cron.unschedule('send-visit-reports')
    where exists (select 1 from cron.job where jobname = 'send-visit-reports');
  perform cron.schedule('send-visit-reports', '*/15 * * * *', format(
    $job$select net.http_post(
      url := %L,
      headers := jsonb_build_object('Content-Type','application/json','x-cron-secret',%L),
      body := '{}'::jsonb)$job$, v_url, v_secret));
  raise notice 'جُدول الإرسال الآلي كل 15 دقيقة ✓';
end $$;

-- تحقق: أعمدة الحالة والـBucket والجدولة
select column_name from information_schema.columns
 where table_schema = 'public' and table_name = 'visits'
   and column_name like 'report_%' order by column_name;
select id, public from storage.buckets where id = 'visit-reports';
select jobname, schedule, active from cron.job where jobname = 'send-visit-reports';

-- ===== منح خدمة الإرسال الآلي (step19) =====
-- الخطوة 19: منح service_role صلاحيات الإرسال الآلي + تحديث حالة الإرسال لصاحب الزيارة
-- آمن لإعادة التشغيل. يُشغَّل مرة واحدة في Supabase ← SQL Editor ← New query ← Run
-- (بعد step18). لا أسرار في هذا الملف.
-- سبب الخطوة: permission denied for table visits عند الإرسال الآلي، لأن دور
-- service_role لم يكن يملك منح Data API على جداول النظام رغم تجاوزه RLS عادةً.

-- 1) منح دور الخدمة ما تحتاجه Edge Function المجدولة فقط
grant usage on schema public to service_role;
grant usage on schema storage to service_role;

do $$
declare
  t text;
begin
  foreach t in array array['visits','profiles','form_config','notifications','activity_log'] loop
    if to_regclass('public.' || t) is not null then
      execute format('grant select, insert, update, delete on table public.%I to service_role', t);
      execute format('alter table public.%I enable row level security', t);
      execute format('drop policy if exists %I on public.%I', t || '_service_role_all', t);
      execute format(
        'create policy %I on public.%I for all to service_role using (true) with check (true)',
        t || '_service_role_all', t);
    end if;
  end loop;
end $$;

-- التسلسلات الحالية والمستقبلية (الهويات/العدادات إن وجدت)
grant usage, select, update on all sequences in schema public to service_role;
grant usage, select, update on all sequences in schema storage to service_role;
alter default privileges in schema public
  grant select, insert, update, delete on tables to service_role;
alter default privileges in schema public
  grant usage, select, update on sequences to service_role;

-- 2) Bucket تقارير PDF: منح الجداول وسياسة خاصة بالدور على هذا الـBucket فقط
grant select, insert, update, delete on table storage.objects to service_role;
grant select, insert, update, delete on table storage.buckets to service_role;
drop policy if exists visit_reports_service_role_all on storage.objects;
create policy visit_reports_service_role_all on storage.objects
  for all to service_role
  using (bucket_id = 'visit-reports')
  with check (bucket_id = 'visit-reports');

-- 3) الإرسال الفوري بعميل المستخدم: صاحب الزيارة صاحب صلاحية إيميل الأخصائي
-- يستطيع تحديث حالة الإرسال حتى بعد انتهاء السماحية/الاعتماد، والحارس التالي
-- يمنعه عندها من تغيير أي محتوى آخر في الزيارة.
drop policy if exists visits_report_email_update on public.visits;
create policy visits_report_email_update on public.visits for update
  using (
    supervisor_id = auth.uid()
    and deleted_at is null
    and public.is_active_user()
    and public.has_perm('specialistEmail'))
  with check (
    supervisor_id = auth.uid()
    and deleted_at is null
    and public.is_active_user()
    and public.has_perm('specialistEmail'));

create or replace function public.guard_report_email_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is not null
     and auth.uid() = old.supervisor_id
     and not public.is_admin()
     and not (
       (old.status <> 'approved' and old.created_at > now() - public.grace_interval())
       or (old.unlock_until is not null and old.unlock_until > now())
     ) then
    -- خارج فترة التعديل: تُحفظ كل الأعمدة كما هي إلا أعمدة تقرير الإيميل
    new.id := old.id;
    new.supervisor_id := old.supervisor_id;
    new.school_name := old.school_name;
    new.specialist_name := old.specialist_name;
    new.visit_date := old.visit_date;
    new.form_data := old.form_data;
    new.total_score := old.total_score;
    new.percentage := old.percentage;
    new.rating := old.rating;
    new.status := old.status;
    new.approved_by := old.approved_by;
    new.approved_at := old.approved_at;
    new.admin_comment := old.admin_comment;
    new.unlock_until := old.unlock_until;
    new.deleted_at := old.deleted_at;
    new.deleted_by := old.deleted_by;
    new.created_at := old.created_at;
  end if;
  return new;
end; $$;
drop trigger if exists visits_guard_report_email_update on public.visits;
create trigger visits_guard_report_email_update
  before update on public.visits
  for each row execute function public.guard_report_email_update();

-- 4) تحقق: يجب أن تكون كل القيم true، والـBucket غير عام، والسياسات موجودة
select t.table_name, p.privilege,
       has_table_privilege('service_role', 'public.' || t.table_name, p.privilege) as granted
from (values ('visits'),('profiles'),('form_config'),('notifications'),('activity_log')) as t(table_name)
cross join (values ('select'),('insert'),('update'),('delete')) as p(privilege)
order by t.table_name, p.privilege;
select 'storage.objects' as object_name,
       has_table_privilege('service_role', 'storage.objects', 'select') as can_select,
       has_table_privilege('service_role', 'storage.objects', 'insert') as can_insert,
       has_table_privilege('service_role', 'storage.objects', 'update') as can_update,
       has_table_privilege('service_role', 'storage.objects', 'delete') as can_delete;
select id, public from storage.buckets where id = 'visit-reports';
select schemaname, tablename, policyname, roles
from pg_policies
where policyname like '%service_role_all'
   or policyname = 'visits_report_email_update'
order by schemaname, tablename, policyname;
select jobname, schedule, active from cron.job where jobname = 'send-visit-reports';

-- step21: مجموعات مدارس مسماة لربط المشرفين (إصدار 2026.12.22-12)
-- آمن لإعادة التشغيل. شغّله مرة واحدة في Supabase SQL Editor.
-- يعتمد على دالة can_link_supervisor_schools() من step20 (يُنشئها هنا أيضًا إن غابت).

create or replace function public.can_link_supervisor_schools()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and is_active
      and (role = 'admin'
           or coalesce((permissions ->> 'linkSupervisorSchools')::boolean, false))
  );
$$;

create table if not exists public.school_groups (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  school_keys jsonb not null default '[]'::jsonb,
  updated_by uuid,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.school_groups enable row level security;

drop policy if exists school_groups_select on public.school_groups;
create policy school_groups_select on public.school_groups for select
  using (public.can_link_supervisor_schools());

drop policy if exists school_groups_write on public.school_groups;
create policy school_groups_write on public.school_groups for all
  using (public.can_link_supervisor_schools())
  with check (public.can_link_supervisor_schools());

grant select, insert, update, delete on public.school_groups to authenticated;
grant select, insert, update, delete on public.school_groups to service_role;

-- تحقق: يجب أن يظهر الجدول وسياستاه
select policyname, cmd from pg_policies
where schemaname = 'public' and tablename = 'school_groups'
order by policyname;
select count(*) as school_groups_count from public.school_groups;

-- أنواع خطة فصلية وسنوية + زيارة مستحدثة خارج الخطة في أي وقت
do $$ begin
  alter table public.visit_plans drop constraint if exists visit_plans_period_type_check;
  alter table public.visit_plans add constraint visit_plans_period_type_check
    check (period_type in ('weekly','monthly','semester','yearly'));
exception when others then null; end $$;

alter table public.visit_plan_items
  add column if not exists is_adhoc boolean not null default false;

-- الإضافة: في مسودة كالمعتاد، أو زيارة مستحدثة لصاحب الخطة حتى لو معتمدة
drop policy if exists visit_plan_items_insert on public.visit_plan_items;
create policy visit_plan_items_insert on public.visit_plan_items for insert
  with check (public.can_edit_plan(supervisor_id) and exists (
    select 1 from public.visit_plans p
    where p.id = plan_id and p.supervisor_id = supervisor_id
      and (p.status = 'draft' or public.is_plan_manager() or is_adhoc)));

select column_name from information_schema.columns
where table_schema='public' and table_name='visit_plan_items' and column_name='is_adhoc';

-- صلاحية «الاطلاع على كامل خطة الزيارات» (view_full_plan): اطلاع فقط، منفصلة عن الإدارة/الاعتماد
-- كل مشرف يرى خطته فقط ما لم يُمنح هذه الصلاحية (أو إدارة/اعتماد الخطة، أو مشرف أول لفريقه)
create or replace function public.can_view_plan(owner uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_active_user() and (
    owner = auth.uid()
    or public.is_admin()
    or public.has_perm('view_full_plan')
    or public.has_perm('manage_visit_plan')
    or public.has_perm('approve_visit_plan')
    or (public.has_perm('viewTeam') and public.is_team_lead_of(owner)));
$$;
-- step22: إنفاذ صلاحيات المشرفين في قاعدة البيانات (آمن لإعادة التشغيل)
-- القاعدة: المشرف لا ينفّذ إلا ما مُنح صراحة في profiles.permissions
-- أو قالب دوره الافتراضي؛ الأدمن وحده له كل شيء.

-- 1) has_perm: قالب المشرف الأول يشمل اعتماد الخطة كما في الواجهة،
--    وأي دور غير معروف لا يحصل على أي صلاحية افتراضية.
create or replace function public.has_perm(p text) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((
    select case
      when pr.role = 'admin' then true
      when not pr.is_active then false
      when pr.permissions ? p then coalesce((pr.permissions->>p)::boolean, false)
      when pr.role = 'senior' then p in ('createVisit','editOwn','deleteOwn','viewTeam',
        'exportExcel','sharePdf','specialistEmail','activityLog','approve_visit_plan')
      when pr.role = 'supervisor' then p in ('createVisit','editOwn','deleteOwn',
        'exportExcel','sharePdf','specialistEmail')
      else false
    end
    from public.profiles pr where pr.id = auth.uid()), false);
$$;

-- 2) قراءة الملفات: نفسه، الأدمن، مشرفه الأول، أو صاحب صلاحية إدارة
--    المستخدمين / ربط المشرفين بالمدارس (يحتاجها لعمله فقط).
drop policy if exists profiles_select on public.profiles;
create policy profiles_select on public.profiles for select using (
  id = auth.uid() or public.is_admin() or public.is_team_lead_of(id)
  or public.has_perm('manageUsers') or public.has_perm('linkSupervisorSchools'));

-- 3) تأكيد سياسات الكتابة بالصلاحية (كانت موجودة؛ إعادة إنشاء آمنة)
drop policy if exists reference_admin_write on public.reference_records;
create policy reference_admin_write on public.reference_records for all
  using (public.is_admin() or public.has_perm('referenceEdit'))
  with check (public.is_admin() or public.has_perm('referenceEdit'));

drop policy if exists form_config_admin_write on public.form_config;
create policy form_config_admin_write on public.form_config for all
  using (public.is_admin() or public.has_perm('editConfig'))
  with check (public.is_admin() or public.has_perm('editConfig'));

drop policy if exists form_config_history_admin on public.form_config_history;
create policy form_config_history_admin on public.form_config_history for all
  using (public.is_admin() or public.has_perm('editConfig'))
  with check (public.is_admin() or public.has_perm('editConfig'));

drop policy if exists activity_select on public.activity_log;
create policy activity_select on public.activity_log for select using (
  public.is_admin() or public.has_perm('activityLog') or user_id = auth.uid());

-- تحقق: قائمة المشرفين وصلاحياتهم الصريحة لمراجعة الأدمن
select email, role, is_active, permissions
from public.profiles
order by role, email;
-- step23: إصلاح حذف المشرف زيارته (حذف ناعم) + تأكيد مسار إرسال الإيميل
-- آمن لإعادة التشغيل. شغّله مرة واحدة في Supabase SQL Editor.
-- السبب: تحديث deleted_at يُخرج الصف من سياسة القراءة (deleted_at is null)
-- فيرفض Postgres التحديث برسالة new row violates row-level security policy.

-- 1) صاحب الزيارة يقرأ زياراته المحذوفة ناعمًا أيضًا (الواجهة تفلترها من السجل،
--    وسلة المحذوفات محجوبة بصلاحية trash)، حتى لا يصطدم الحذف الناعم بالقراءة.
drop policy if exists visits_owner_deleted_select on public.visits;
create policy visits_owner_deleted_select on public.visits for select using (
  supervisor_id = auth.uid() and deleted_at is not null and public.is_active_user());

-- 2) سياسة حذف ناعم صريحة: صاحب الزيارة صاحب صلاحية deleteOwn داخل
--    السماحية أو الفتح الاستثنائي، وغير المعتمدة.
drop policy if exists visits_owner_soft_delete on public.visits;
create policy visits_owner_soft_delete on public.visits for update
  using (supervisor_id = auth.uid() and deleted_at is null and public.is_active_user()
    and public.has_perm('deleteOwn')
    and ((status <> 'approved' and created_at > now() - public.grace_interval())
      or (unlock_until is not null and unlock_until > now())))
  with check (supervisor_id = auth.uid() and public.is_active_user());

-- 3) تأكيد سياسة تحديث حالة إرسال الإيميل لصاحب الزيارة صاحب الصلاحية
drop policy if exists visits_report_email_update on public.visits;
create policy visits_report_email_update on public.visits for update
  using (supervisor_id = auth.uid() and deleted_at is null and public.is_active_user()
    and public.has_perm('specialistEmail'))
  with check (supervisor_id = auth.uid() and deleted_at is null and public.is_active_user()
    and public.has_perm('specialistEmail'));

-- تحقق: السياسات الثلاث موجودة
select policyname, cmd from pg_policies
where schemaname = 'public' and tablename = 'visits'
  and policyname in ('visits_owner_deleted_select','visits_owner_soft_delete','visits_report_email_update')
order by policyname;
-- step24: صلاحية مستقلة «استيراد ملف ربط مشرف بمدرسة» (importSupervisorSchools)
-- للأدمن أو من يُمنح الصلاحية فقط، منفصلة عن صلاحية ربط المشرفين بالمدارس.
-- آمن لإعادة التشغيل. شغّله مرة واحدة في Supabase SQL Editor.

-- 1) دالة الصلاحية
create or replace function public.can_import_supervisor_school_links()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and is_active
      and (role = 'admin'
           or coalesce((permissions ->> 'importSupervisorSchools')::boolean, false))
  );
$$;

-- 2) حفظ الربط المستورد عبر دالة واحدة تتحقق من الصلاحية داخل قاعدة البيانات،
--    فلا يستطيع من لا يملكها الحفظ حتى لو تجاوز الواجهة.
--    p_rows: [{"supervisor_id":"uuid","school_key":"...","school_name":"..."}]
--    p_mode: 'merge' دمج مع الحالي | 'replace' استبدال ربط المشرفين الواردين
create or replace function public.import_supervisor_school_links(p_rows jsonb, p_mode text default 'merge')
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count integer;
begin
  if not public.can_import_supervisor_school_links() then
    raise exception 'ليست لديك صلاحية استيراد ملف ربط مشرف بمدرسة';
  end if;
  if p_mode not in ('merge', 'replace') then
    raise exception 'طريقة استيراد غير صحيحة';
  end if;
  if p_rows is null or jsonb_typeof(p_rows) <> 'array' or jsonb_array_length(p_rows) = 0 then
    raise exception 'لا روابط صالحة في الملف';
  end if;
  if jsonb_array_length(p_rows) > 5000 then
    raise exception 'الملف كبير جدًا: الحد الأقصى 5000 رابط في الاستيراد الواحد';
  end if;

  -- تحقق: كل مشرف وارد موجود ونشط، وكل مدرسة لها مفتاح
  if exists (
    select 1
    from jsonb_to_recordset(p_rows) as r(supervisor_id uuid, school_key text, school_name text)
    left join public.profiles pr on pr.id = r.supervisor_id and pr.is_active
    where pr.id is null or coalesce(trim(r.school_key), '') = ''
  ) then
    raise exception 'في الملف مشرف غير موجود/غير نشط أو مدرسة بلا مفتاح';
  end if;

  if p_mode = 'replace' then
    delete from public.supervisor_schools ss
    where ss.supervisor_id in (
      select distinct r.supervisor_id
      from jsonb_to_recordset(p_rows) as r(supervisor_id uuid, school_key text, school_name text)
    );
  end if;

  insert into public.supervisor_schools (supervisor_id, school_key, school_name)
  select distinct r.supervisor_id, trim(r.school_key), coalesce(r.school_name, '')
  from jsonb_to_recordset(p_rows) as r(supervisor_id uuid, school_key text, school_name text)
  on conflict (supervisor_id, school_key)
  do update set school_name = excluded.school_name;

  select count(*) into v_count
  from (
    select distinct r.supervisor_id, trim(r.school_key) as school_key
    from jsonb_to_recordset(p_rows) as r(supervisor_id uuid, school_key text, school_name text)
  ) d;
  return v_count;
end;
$$;

revoke all on function public.import_supervisor_school_links(jsonb, text) from public;
grant execute on function public.import_supervisor_school_links(jsonb, text) to authenticated;
grant execute on function public.can_import_supervisor_school_links() to authenticated;

-- 3) صاحب صلاحية الاستيراد يحتاج قراءة قائمة المشرفين والروابط الحالية لعمله فقط
drop policy if exists profiles_select on public.profiles;
create policy profiles_select on public.profiles for select using (
  id = auth.uid() or public.is_admin() or public.is_team_lead_of(id)
  or public.has_perm('manageUsers') or public.has_perm('linkSupervisorSchools')
  or public.has_perm('importSupervisorSchools'));

drop policy if exists sup_schools_select on public.supervisor_schools;
create policy sup_schools_select on public.supervisor_schools for select using (
  public.can_link_supervisor_schools()
  or public.can_import_supervisor_school_links()
  or supervisor_id = auth.uid()
  or public.is_team_lead_of(supervisor_id));

-- ملاحظة: كتابة supervisor_schools مباشرة تبقى لصاحب صلاحية الربط فقط (step20)،
-- والاستيراد يمر حصرًا عبر الدالة أعلاه بصلاحية الاستيراد.

-- تحقق: الدالتان موجودتان (false طبيعية في SQL Editor بلا جلسة مستخدم)
select public.can_import_supervisor_school_links() as can_import_for_current_user;
select proname from pg_proc
where pronamespace = 'public'::regnamespace
  and proname in ('can_import_supervisor_school_links', 'import_supervisor_school_links')
order by proname;

-- step25: إعدادات استهداف المدارس في توليد الخطة لكل مشرف على حدة
-- (نوع المدارس: حكومي/خاصة/حكومي وخاصة، والإجمالي وعدد الحكومي وعدد الخاصة)
-- تُحفظ لكل مشرف وتُستدعى عند توليد خطته. آمن لإعادة التشغيل.
-- يعتمد على دوال is_admin/has_perm/is_team_lead_of من الخطوات السابقة.

create table if not exists public.supervisor_plan_targets (
  supervisor_id uuid primary key references public.profiles(id) on delete cascade,
  school_kind text not null default 'both'
    check (school_kind in ('gov', 'private', 'both')),
  target_total int not null default 0 check (target_total >= 0),
  gov_count int not null default 0 check (gov_count >= 0),
  private_count int not null default 0 check (private_count >= 0),
  updated_by uuid,
  updated_at timestamptz not null default now()
);

alter table public.supervisor_plan_targets enable row level security;

-- القراءة: المشرف نفسه، الأدمن، مدير الخطة، صاحب الاطلاع على كامل الخطة،
-- صاحب صلاحية ربط المشرفين بالمدارس، والمشرف الأول لفريقه.
drop policy if exists plan_targets_select on public.supervisor_plan_targets;
create policy plan_targets_select on public.supervisor_plan_targets for select using (
  supervisor_id = auth.uid()
  or public.is_admin()
  or public.has_perm('manage_visit_plan')
  or public.has_perm('view_full_plan')
  or public.has_perm('linkSupervisorSchools')
  or public.is_team_lead_of(supervisor_id));

-- الكتابة: المشرف نفسه لإعداداته، أو الأدمن/مدير الخطة/صاحب صلاحية الربط لأي مشرف.
drop policy if exists plan_targets_write on public.supervisor_plan_targets;
create policy plan_targets_write on public.supervisor_plan_targets for all
  using (
    supervisor_id = auth.uid()
    or public.is_admin()
    or public.has_perm('manage_visit_plan')
    or public.has_perm('linkSupervisorSchools'))
  with check (
    supervisor_id = auth.uid()
    or public.is_admin()
    or public.has_perm('manage_visit_plan')
    or public.has_perm('linkSupervisorSchools'));

grant select, insert, update, delete on public.supervisor_plan_targets to authenticated;
grant select, insert, update, delete on public.supervisor_plan_targets to service_role;

-- تحقق: الجدول موجود وسياستاه قائمتان
select policyname, cmd from pg_policies
where schemaname = 'public' and tablename = 'supervisor_plan_targets'
order by policyname;
select count(*) as saved_targets from public.supervisor_plan_targets;

-- step26: الخطة لا تظهر للمشرف في سجل الزيارات ولا تنبيهاتها إلا بعد اعتمادها
-- من الأدمن أو صاحب صلاحية اعتماد الخطة (approve_visit_plan).
-- إنفاذ قاعدة بيانات: إشعارات تنبيه الخطة (plan_reminder) لا تُنشأ للمشرف
-- صاحب خطة غير معتمدة، إلا إن كان أدمن أو صاحب صلاحية الاعتماد.
-- (يبقى المشرف قادرًا على تحرير مسودة خطته من شاشة خطة الزيارات.)
-- آمن لإعادة التشغيل.

create or replace function public.plan_item_approved(p_item_id uuid)
returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1
    from public.visit_plan_items i
    join public.visit_plans p on p.id = i.plan_id
    where i.id = p_item_id and p.status = 'approved');
$$;
grant execute on function public.plan_item_approved(uuid) to authenticated;

create or replace function public.guard_plan_reminder_notification()
returns trigger
language plpgsql security definer set search_path = public as $$
declare
  v_item uuid;
  v_approved boolean;
  v_privileged boolean;
begin
  if new.event_type <> 'plan_reminder' then
    return new;
  end if;
  begin
    v_item := nullif(new.details ->> 'plan_item_id', '')::uuid;
  exception when others then
    v_item := null;
  end;
  if v_item is null then
    return new;
  end if;
  v_approved := public.plan_item_approved(v_item);
  select exists (
    select 1 from public.profiles
    where id = new.user_id and is_active
      and (role = 'admin'
           or coalesce((permissions ->> 'approve_visit_plan')::boolean, false)))
  into v_privileged;
  if not v_approved and not v_privileged then
    -- خطة غير معتمدة: لا تنبيه للمشرف صاحبها قبل الاعتماد
    return null;
  end if;
  return new;
end;
$$;

drop trigger if exists notifications_plan_reminder_guard on public.notifications;
create trigger notifications_plan_reminder_guard
  before insert on public.notifications
  for each row execute function public.guard_plan_reminder_notification();

-- تحقق: الدالة والمشغّل موجودان
select proname from pg_proc
where pronamespace = 'public'::regnamespace
  and proname in ('plan_item_approved', 'guard_plan_reminder_notification')
order by proname;
select tgname from pg_trigger
where tgrelid = 'public.notifications'::regclass
  and tgname = 'notifications_plan_reminder_guard';

-- step27: تعديل الخطة بعد الاعتماد للأدمن أو من اعتمدها فقط + نسخ احتياطي أسبوعي
-- آمن لإعادة التشغيل. يعتمد على دوال is_admin/has_perm/is_plan_manager/can_edit_plan.

-- 1) من يحق له تعديل خطة معتمدة؟ الأدمن أو من اعتمدها (approved_by) فقط
create or replace function public.can_edit_approved_plan(p_plan_id uuid)
returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_active_user() and exists (
    select 1 from public.visit_plans p
    where p.id = p_plan_id and p.status = 'approved'
      and (public.is_admin() or p.approved_by = auth.uid()));
$$;
grant execute on function public.can_edit_approved_plan(uuid) to authenticated;

-- 2) حارس بنود الخطة محدّث: المعتمدة لا يعدّلها إلا الأدمن أو من اعتمدها،
--    عدا تحديث حالة التنفيذ والربط بالزيارة المنفذة لصاحبها.
create or replace function public.guard_visit_plan_item() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  v_status text;
  v_approved_by uuid;
  v_can_approved boolean;
begin
  if tg_op = 'DELETE' then
    select status, approved_by into v_status, v_approved_by
      from public.visit_plans where id = old.plan_id;
    if v_status = 'approved'
       and not (public.is_admin() or v_approved_by = auth.uid()) then
      raise exception 'الخطة معتمدة؛ تعديلها للأدمن أو من اعتمدها فقط';
    end if;
    if v_status = 'pending' and not public.is_plan_manager() then
      raise exception 'الخطة قيد الاعتماد ومقفلة على المشرف';
    end if;
    return old;
  end if;
  select status, approved_by into v_status, v_approved_by
    from public.visit_plans where id = new.plan_id;
  v_can_approved := public.is_admin() or v_approved_by = auth.uid();
  if tg_op = 'INSERT' then
    if v_status = 'approved' and not v_can_approved then
      raise exception 'الخطة معتمدة؛ تعديلها للأدمن أو من اعتمدها فقط';
    end if;
    if v_status = 'pending' and not public.is_plan_manager() then
      raise exception 'الخطة قيد الاعتماد ومقفلة على المشرف';
    end if;
    new.created_by := coalesce(new.created_by, auth.uid());
    return new;
  end if;
  new.plan_id := old.plan_id;
  new.supervisor_id := old.supervisor_id;
  new.created_by := old.created_by;
  new.created_at := old.created_at;
  new.updated_at := now();
  if v_status = 'approved' and not v_can_approved then
    -- للمشرف يُسمح فقط بتحديث حالة التنفيذ والربط بالزيارة المنفذة
    new.school_name := old.school_name;
    new.wilayat := old.wilayat;
    new.specialist_name := old.specialist_name;
    new.visit_date := old.visit_date;
    new.visit_time := old.visit_time;
    new.goal := old.goal;
    new.notes := old.notes;
    new.visit_time := old.visit_time;
  end if;
  if v_status = 'pending' and not public.is_plan_manager() then
    new.school_name := old.school_name;
    new.wilayat := old.wilayat;
    new.specialist_name := old.specialist_name;
    new.visit_date := old.visit_date;
    new.visit_time := old.visit_time;
    new.goal := old.goal;
    new.notes := old.notes;
  end if;
  return new;
end; $$;
drop trigger if exists visit_plan_items_guard on public.visit_plan_items;
create trigger visit_plan_items_guard before insert or update or delete on public.visit_plan_items
  for each row execute function public.guard_visit_plan_item();

-- سياسات البنود: الإضافة/الحذف في المعتمدة للأدمن أو من اعتمدها
drop policy if exists visit_plan_items_insert on public.visit_plan_items;
create policy visit_plan_items_insert on public.visit_plan_items for insert
  with check (public.can_edit_plan(supervisor_id) and exists (
    select 1 from public.visit_plans p
    where p.id = plan_id and p.supervisor_id = supervisor_id
      and (p.status = 'draft'
           or (p.status = 'approved' and public.can_edit_approved_plan(p.id)))));
drop policy if exists visit_plan_items_delete on public.visit_plan_items;
create policy visit_plan_items_delete on public.visit_plan_items for delete
  using (public.can_edit_plan(supervisor_id) and exists (
    select 1 from public.visit_plans p where p.id = plan_id
      and (p.status = 'draft'
           or (p.status = 'approved' and public.can_edit_approved_plan(p.id)))));

-- 3) نسخ احتياطي مجدول أسبوعي: لقطات داخل قاعدة البيانات
create extension if not exists pg_cron;

create table if not exists public.backup_snapshots (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  created_by uuid,
  visits jsonb not null default '[]'::jsonb,
  visit_plans jsonb not null default '[]'::jsonb,
  visit_plan_items jsonb not null default '[]'::jsonb,
  reference_records jsonb not null default '[]'::jsonb,
  supervisor_schools jsonb not null default '[]'::jsonb,
  profiles jsonb not null default '[]'::jsonb,
  form_config jsonb
);
alter table public.backup_snapshots enable row level security;
drop policy if exists backup_snapshots_admin on public.backup_snapshots;
create policy backup_snapshots_admin on public.backup_snapshots for select
  using (public.is_admin() or public.has_perm('backup'));
grant select on public.backup_snapshots to authenticated;
grant select, insert, update, delete on public.backup_snapshots to service_role;

create or replace function public.create_backup_snapshot()
returns uuid
language plpgsql security definer set search_path = public as $$
declare v_id uuid;
begin
  if auth.uid() is not null
     and not (public.is_admin() or public.has_perm('backup')) then
    raise exception 'ليست لديك صلاحية النسخ الاحتياطي';
  end if;
  insert into public.backup_snapshots
    (created_by, visits, visit_plans, visit_plan_items,
     reference_records, supervisor_schools, profiles, form_config)
  select auth.uid(),
    coalesce((select jsonb_agg(to_jsonb(v)) from public.visits v), '[]'::jsonb),
    coalesce((select jsonb_agg(to_jsonb(p)) from public.visit_plans p), '[]'::jsonb),
    coalesce((select jsonb_agg(to_jsonb(i)) from public.visit_plan_items i), '[]'::jsonb),
    coalesce((select jsonb_agg(to_jsonb(r)) from public.reference_records r), '[]'::jsonb),
    coalesce((select jsonb_agg(to_jsonb(s)) from public.supervisor_schools s), '[]'::jsonb),
    coalesce((select jsonb_agg(jsonb_build_object(
        'id', pr.id, 'email', pr.email, 'full_name', pr.full_name,
        'role', pr.role, 'is_active', pr.is_active,
        'permissions', pr.permissions, 'monthly_target', pr.monthly_target))
      from public.profiles pr), '[]'::jsonb),
    (select config from public.form_config where id = 1)
  returning id into v_id;
  -- الاحتفاظ بآخر 12 لقطة أسبوعية
  delete from public.backup_snapshots
  where id not in (select id from public.backup_snapshots
                   order by created_at desc limit 12);
  return v_id;
end; $$;
grant execute on function public.create_backup_snapshot() to authenticated;

-- جدولة أسبوعية: كل أحد 02:00
select cron.unschedule('weekly-backup-snapshot')
where exists (select 1 from cron.job where jobname = 'weekly-backup-snapshot');
select cron.schedule('weekly-backup-snapshot', '0 2 * * 0',
  $$select public.create_backup_snapshot()$$);

-- تحقق: الدوال والجدولة
select proname from pg_proc
where pronamespace = 'public'::regnamespace
  and proname in ('can_edit_approved_plan', 'create_backup_snapshot')
order by proname;
select jobname, schedule, active from cron.job
where jobname = 'weekly-backup-snapshot';
-- step28: مراجعة المشرف لمسودة الخطة الجماعية وموافقته قبل الاعتماد
-- مهلة 5 أيام عمل؛ بعد موافقته أو انتهاء المهلة يعتمدها الأدمن/صاحب صلاحية الاعتماد.
-- آمن لإعادة التشغيل.
alter table public.visit_plans add column if not exists review_status text not null default 'none';
alter table public.visit_plans add column if not exists review_sent_at timestamptz;
alter table public.visit_plans add column if not exists review_deadline date;
alter table public.visit_plans add column if not exists supervisor_decision_at timestamptz;
alter table public.visit_plans add column if not exists supervisor_note text not null default '';
do $$ begin
  alter table public.visit_plans drop constraint if exists visit_plans_review_status_check;
  alter table public.visit_plans add constraint visit_plans_review_status_check
    check (review_status in ('none','awaiting','approved','changes_requested'));
exception when others then null; end $$;

-- قرار المشرف صاحب الخطة فقط، أثناء انتظار موافقته
create or replace function public.supervisor_review_plan(p_plan_id uuid, p_decision text, p_note text default '')
returns public.visit_plans
language plpgsql security definer set search_path = public as $$
declare v_plan public.visit_plans;
begin
  if p_decision not in ('approved','changes_requested') then
    raise exception 'قرار غير صالح';
  end if;
  if p_decision = 'changes_requested' and coalesce(trim(p_note),'') = '' then
    raise exception 'اكتب ملاحظة التعديل المطلوب';
  end if;
  update public.visit_plans
     set review_status = p_decision,
         supervisor_decision_at = now(),
         supervisor_note = coalesce(trim(p_note),'')
   where id = p_plan_id and supervisor_id = auth.uid()
     and status <> 'approved' and review_status = 'awaiting'
  returning * into v_plan;
  if v_plan.id is null then
    raise exception 'هذه الخطة ليست بانتظار موافقتك أو ليست خطتك';
  end if;
  return v_plan;
end; $$;
grant execute on function public.supervisor_review_plan(uuid,text,text) to authenticated;

-- حارس الخطة محدّث: الاعتماد بعد موافقة المشرف أو انتهاء مهلة 5 أيام عمل
create or replace function public.guard_visit_plan_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.supervisor_id := old.supervisor_id;
  new.period_type := old.period_type;
  new.period_start := old.period_start;
  new.period_end := old.period_end;
  new.created_by := old.created_by;
  new.created_at := old.created_at;
  new.updated_at := now();
  -- حقول المراجعة: يغيّرها مدير الخطة (إرسال/إعادة إرسال) أو صاحبها (قراره عبر الدالة)
  if (new.review_status, new.review_sent_at, new.review_deadline,
      new.supervisor_decision_at, new.supervisor_note)
     is distinct from
     (old.review_status, old.review_sent_at, old.review_deadline,
      old.supervisor_decision_at, old.supervisor_note) then
    if not (public.is_plan_manager() or old.supervisor_id = auth.uid()) then
      raise exception 'لا يمكنك تغيير حالة مراجعة هذه الخطة';
    end if;
  end if;
  if new.status is distinct from old.status then
    if old.status = 'draft' and new.status = 'pending' then
      if not public.can_edit_plan(old.supervisor_id) then
        raise exception 'لا يمكنك إرسال خطة مشرف آخر للاعتماد';
      end if;
      new.submitted_by := auth.uid();
      new.submitted_at := now();
      new.approved_by := null;
      new.approved_at := null;
    elsif new.status = 'approved' and old.status in ('draft','pending') then
      if not (public.is_admin() or public.has_perm('approve_visit_plan')) then
        raise exception 'ليست لديك صلاحية اعتماد خطة الزيارات';
      end if;
      if old.review_status = 'awaiting'
         and not (old.review_deadline is not null and old.review_deadline < current_date) then
        raise exception 'الخطة بانتظار موافقة المشرف؛ لا تُعتمد قبل موافقته أو انتهاء مهلة 5 أيام عمل';
      end if;
      if old.review_status = 'changes_requested' then
        raise exception 'طلب المشرف تعديل الخطة؛ عدّلها وأعد إرسالها لمراجعته قبل الاعتماد';
      end if;
      new.approved_by := auth.uid();
      new.approved_at := now();
      new.submitted_by := old.submitted_by;
      new.submitted_at := old.submitted_at;
    elsif new.status = 'draft' and old.status in ('pending','approved') then
      if old.status = 'approved'
         and not (public.is_admin() or public.has_perm('approve_visit_plan')) then
        raise exception 'الخطة معتمدة؛ إلغاء الاعتماد للأدمن أو صاحب صلاحية الاعتماد فقط';
      end if;
      if old.status = 'pending'
         and not (public.can_edit_plan(old.supervisor_id)
                  or public.is_admin() or public.has_perm('approve_visit_plan')) then
        raise exception 'لا يمكنك إرجاع هذه الخطة إلى مسودة';
      end if;
      new.approved_by := null;
      new.approved_at := null;
      new.submitted_by := null;
      new.submitted_at := null;
    else
      raise exception 'انتقال حالة غير مسموح لخطة الزيارات';
    end if;
  else
    new.approved_by := old.approved_by;
    new.approved_at := old.approved_at;
    new.submitted_by := old.submitted_by;
    new.submitted_at := old.submitted_at;
  end if;
  return new;
end; $$;
drop trigger if exists visit_plans_guard_update on public.visit_plans;
create trigger visit_plans_guard_update before update on public.visit_plans
  for each row execute function public.guard_visit_plan_update();

-- تحقق: الأعمدة والدالة موجودة
select column_name from information_schema.columns
where table_schema='public' and table_name='visit_plans'
  and column_name in ('review_status','review_deadline','supervisor_note')
order by column_name;
select proname from pg_proc
where pronamespace='public'::regnamespace and proname='supervisor_review_plan';
-- step29: المشرف يعدّل بنود مسودة خطته المرسلة له، وسبب التعديل اختياري
-- بعد موافقته تبقى مسودة بانتظار الاعتماد ولا تظهر في سجل الزيارات حتى تُعتمد.
-- آمن لإعادة التشغيل. يعتمد على step28.
alter table public.visit_plans add column if not exists review_status text not null default 'none';
alter table public.visit_plans add column if not exists supervisor_note text not null default '';

-- قرار المشرف: سبب التعديل اختياري في الموافقة وطلب التعديل
create or replace function public.supervisor_review_plan(p_plan_id uuid, p_decision text, p_note text default '')
returns public.visit_plans
language plpgsql security definer set search_path = public as $$
declare v_plan public.visit_plans;
begin
  if p_decision not in ('approved','changes_requested') then
    raise exception 'قرار غير صالح';
  end if;
  update public.visit_plans
     set review_status = p_decision,
         supervisor_decision_at = now(),
         supervisor_note = coalesce(trim(p_note),'')
   where id = p_plan_id and supervisor_id = auth.uid()
     and status <> 'approved' and review_status = 'awaiting'
  returning * into v_plan;
  if v_plan.id is null then
    raise exception 'هذه الخطة ليست بانتظار موافقتك أو ليست خطتك';
  end if;
  return v_plan;
end; $$;
grant execute on function public.supervisor_review_plan(uuid,text,text) to authenticated;

-- حارس بنود الخطة: صاحب المسودة يعدّلها أثناء انتظار موافقته أو بعد طلب تعديل،
-- وبعد موافقته تُقفل عليه حتى الاعتماد (عدا حالة التنفيذ والربط)، والمعتمدة للأدمن/من اعتمدها.
create or replace function public.guard_visit_plan_item() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  v_status text; v_review text; v_approved_by uuid; v_owner uuid; v_can_approved boolean;
begin
  if tg_op = 'DELETE' then
    select status, review_status, approved_by, supervisor_id
      into v_status, v_review, v_approved_by, v_owner
      from public.visit_plans where id = old.plan_id;
    if v_status = 'approved' and not (public.is_admin() or v_approved_by = auth.uid()) then
      raise exception 'الخطة معتمدة؛ تعديلها للأدمن أو من اعتمدها فقط';
    end if;
    if v_status = 'pending' and not public.is_plan_manager() then
      raise exception 'الخطة قيد الاعتماد ومقفلة على المشرف';
    end if;
    if v_review = 'approved' and v_owner = auth.uid() and not public.is_plan_manager() then
      raise exception 'وافقت على هذه المسودة وهي بانتظار الاعتماد؛ تعديلها للأدمن أو صاحب صلاحية الاعتماد';
    end if;
    return old;
  end if;
  select status, review_status, approved_by, supervisor_id
    into v_status, v_review, v_approved_by, v_owner
    from public.visit_plans where id = new.plan_id;
  v_can_approved := public.is_admin() or v_approved_by = auth.uid();
  if tg_op = 'INSERT' then
    if v_status = 'approved' and not v_can_approved then
      raise exception 'الخطة معتمدة؛ تعديلها للأدمن أو من اعتمدها فقط';
    end if;
    if v_status = 'pending' and not public.is_plan_manager() then
      raise exception 'الخطة قيد الاعتماد ومقفلة على المشرف';
    end if;
    if v_review = 'approved' and v_owner = auth.uid() and not public.is_plan_manager() then
      raise exception 'وافقت على هذه المسودة وهي بانتظار الاعتماد؛ تعديلها للأدمن أو صاحب صلاحية الاعتماد';
    end if;
    new.created_by := coalesce(new.created_by, auth.uid());
    return new;
  end if;
  new.plan_id := old.plan_id;
  new.supervisor_id := old.supervisor_id;
  new.created_by := old.created_by;
  new.created_at := old.created_at;
  new.updated_at := now();
  if (v_status = 'approved' and not v_can_approved)
     or (v_status = 'pending' and not public.is_plan_manager())
     or (v_review = 'approved' and v_owner = auth.uid() and not public.is_plan_manager()) then
    new.school_name := old.school_name;
    new.wilayat := old.wilayat;
    new.specialist_name := old.specialist_name;
    new.visit_date := old.visit_date;
    new.visit_time := old.visit_time;
    new.goal := old.goal;
    new.notes := old.notes;
  end if;
  return new;
end; $$;
drop trigger if exists visit_plan_items_guard on public.visit_plan_items;
create trigger visit_plan_items_guard before insert or update or delete on public.visit_plan_items
  for each row execute function public.guard_visit_plan_item();

-- تحقق
select proname from pg_proc
where pronamespace='public'::regnamespace
  and proname in ('supervisor_review_plan','guard_visit_plan_item')
order by proname;

-- ===== step30: مركز التميز — تدقيق آلي وحماية السجل =====
-- step30: مركز التميز — سجل تدقيق آلي كامل + حماية السجل + فهارس أداء
-- آمن لإعادة التشغيل (idempotent). شغّله مرة واحدة في Supabase SQL Editor.
-- لا يحتوي أي أسرار. يسجّل تغييرات الجداول الأساسية في activity_log الحالي
-- دون نسخ قيم حساسة (لا بيانات صحية ولا كلمات مرور)، فقط نوع العملية والكيان
-- والمعرّف وأسماء الحقول المتغيرة.

-- 1) السماح بسجلات النظام الآلية (المجدولة) بلا مستخدم
alter table public.activity_log alter column user_id drop not null;

-- 2) دالة التسجيل الآلي
create or replace function public.audit_row_change()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_id text;
  v_school text;
  v_changed text[];
begin
  if tg_op = 'DELETE' then
    v_id := (to_jsonb(old) ->> 'id');
    v_school := coalesce(to_jsonb(old) ->> 'school_name', '');
  else
    v_id := (to_jsonb(new) ->> 'id');
    v_school := coalesce(to_jsonb(new) ->> 'school_name', '');
  end if;

  if tg_op = 'UPDATE' then
    select coalesce(array_agg(key order by key), '{}')
      into v_changed
      from jsonb_object_keys(to_jsonb(new)) as key
     where (to_jsonb(new) -> key) is distinct from (to_jsonb(old) -> key)
       and key not in ('updated_at');
  else
    v_changed := '{}';
  end if;

  -- تجاهل تحديثات لا تغيّر شيئًا فعليًا
  if tg_op = 'UPDATE' and coalesce(array_length(v_changed, 1), 0) = 0 then
    return new;
  end if;

  insert into public.activity_log (user_id, action, details)
  values (
    auth.uid(),
    'audit_' || tg_table_name || '_' || lower(tg_op),
    jsonb_build_object(
      'entity', tg_table_name,
      'entity_id', v_id,
      'visit_id', case when tg_table_name = 'visits' then v_id else null end,
      'school', nullif(v_school, ''),
      'changed_fields', to_jsonb(v_changed),
      'source', 'database_trigger'
    )
  );

  if tg_op = 'DELETE' then
    return old;
  end if;
  return new;
exception when others then
  -- لا نعطّل العملية الأصلية إن تعذّر التسجيل لأي سبب
  if tg_op = 'DELETE' then
    return old;
  end if;
  return new;
end;
$$;

-- 3) ربط المشغّلات بالجداول الأساسية الموجودة فقط
do $$
declare
  t text;
begin
  foreach t in array array[
    'visits', 'visit_plans', 'visit_plan_items',
    'profiles', 'reference_records', 'supervisor_schools'
  ] loop
    if to_regclass('public.' || t) is not null then
      execute format('drop trigger if exists audit_%s on public.%I', t, t);
      execute format(
        'create trigger audit_%s after insert or update or delete on public.%I '
        || 'for each row execute function public.audit_row_change()', t, t);
    end if;
  end loop;
end $$;

-- 4) حماية سجل التدقيق من التعديل والحذف
create or replace function public.prevent_activity_log_mutation()
returns trigger
language plpgsql
as $$
begin
  raise exception 'سجل التدقيق محمي: لا يمكن تعديله أو حذف سجلاته';
end;
$$;

drop trigger if exists activity_log_immutable on public.activity_log;
create trigger activity_log_immutable
  before update or delete on public.activity_log
  for each row execute function public.prevent_activity_log_mutation();

revoke update, delete on public.activity_log from authenticated;
revoke update, delete on public.activity_log from anon;

-- 5) فهارس أداء للبحث والتقويم والتدقيق
create index if not exists activity_log_user_idx
  on public.activity_log (user_id, created_at desc);
create index if not exists activity_log_action_idx
  on public.activity_log (action, created_at desc);
create index if not exists visits_school_date_idx
  on public.visits (school_name, visit_date desc);
create index if not exists visits_supervisor_date_idx
  on public.visits (supervisor_id, visit_date desc);

do $$
begin
  if to_regclass('public.visit_plan_items') is not null then
    execute 'create index if not exists visit_plan_items_date_idx '
         || 'on public.visit_plan_items (visit_date)';
  end if;
  if to_regclass('public.reference_records') is not null then
    execute 'create index if not exists reference_records_kind_idx '
         || 'on public.reference_records (kind)';
  end if;
end $$;

-- 6) تحقق: المشغّلات المنشأة (المتوقع: مشغّل لكل جدول موجود + حماية السجل)
select event_object_table as table_name, trigger_name
from information_schema.triggers
where trigger_schema = 'public'
  and (trigger_name like 'audit_%' or trigger_name = 'activity_log_immutable')
order by event_object_table, trigger_name;

-- step36: صلاحية «حذف أو إلغاء خطط الزيارات» (delete_visit_plan)
-- للأدمن تلقائيًا أو من تُمنح له الصلاحية صراحة في profiles.permissions.
-- حذف/إلغاء بند أو خطة مشرف أو خطط عدة مشرفين، بإنفاذ قاعدة البيانات.
-- آمن لإعادة التشغيل (idempotent). شغّله مرة واحدة في Supabase SQL Editor.
-- لا يحتوي أي أسرار.

-- 1) دالة الصلاحية
create or replace function public.can_delete_visit_plan() returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_active_user() and (public.is_admin() or public.has_perm('delete_visit_plan'));
$$;
grant execute on function public.can_delete_visit_plan() to authenticated;

-- 2) صاحب الصلاحية يرى خطط الجميع ليحذف/يلغي مفردًا وجماعيًا
create or replace function public.can_view_plan(owner uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_active_user() and (
    owner = auth.uid()
    or public.is_admin()
    or public.has_perm('view_full_plan')
    or public.has_perm('manage_visit_plan')
    or public.has_perm('approve_visit_plan')
    or public.has_perm('delete_visit_plan')
    or (public.has_perm('viewTeam') and public.is_team_lead_of(owner)));
$$;

-- 3) سياسات الحذف/الإلغاء: الصلاحية المستقلة أو القواعد السابقة كما هي
drop policy if exists visit_plans_delete on public.visit_plans;
create policy visit_plans_delete on public.visit_plans for delete
  using (public.can_delete_visit_plan()
         or (public.can_edit_plan(supervisor_id)
             and (status = 'draft' or public.is_plan_manager())));

drop policy if exists visit_plan_items_delete on public.visit_plan_items;
create policy visit_plan_items_delete on public.visit_plan_items for delete
  using (public.can_delete_visit_plan()
         or (public.can_edit_plan(supervisor_id) and exists (
           select 1 from public.visit_plans p where p.id = plan_id
             and (p.status = 'draft'
                  or (p.status = 'approved' and public.can_edit_approved_plan(p.id))))));

-- الإلغاء تحديث حالة البند إلى cancelled
drop policy if exists visit_plan_items_update on public.visit_plan_items;
create policy visit_plan_items_update on public.visit_plan_items for update
  using (public.can_delete_visit_plan() or public.can_edit_plan(supervisor_id))
  with check (public.can_delete_visit_plan() or public.can_edit_plan(supervisor_id));

-- 4) حارس البنود: صاحب صلاحية الحذف/الإلغاء يحذف أي بند (ولو معتمدة/قيد الاعتماد،
--    بما فيه حذف الخطة كاملة بالحذف المتسلسل)، ويلغي فقط دون تعديل بقية الحقول.
create or replace function public.guard_visit_plan_item() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  v_status text; v_review text; v_approved_by uuid; v_owner uuid; v_can_approved boolean;
  v_delete_perm boolean := public.has_perm('delete_visit_plan');
begin
  if tg_op = 'DELETE' then
    if v_delete_perm or public.is_admin() then return old; end if;
    select status, review_status, approved_by, supervisor_id
      into v_status, v_review, v_approved_by, v_owner
      from public.visit_plans where id = old.plan_id;
    if v_status = 'approved' and not (public.is_admin() or v_approved_by = auth.uid()) then
      raise exception 'الخطة معتمدة؛ تعديلها للأدمن أو من اعتمدها فقط';
    end if;
    if v_status = 'pending' and not public.is_plan_manager() then
      raise exception 'الخطة قيد الاعتماد ومقفلة على المشرف';
    end if;
    if v_review = 'approved' and v_owner = auth.uid() and not public.is_plan_manager() then
      raise exception 'وافقت على هذه المسودة وهي بانتظار الاعتماد؛ تعديلها للأدمن أو صاحب صلاحية الاعتماد';
    end if;
    return old;
  end if;
  select status, review_status, approved_by, supervisor_id
    into v_status, v_review, v_approved_by, v_owner
    from public.visit_plans where id = new.plan_id;
  v_can_approved := public.is_admin() or v_approved_by = auth.uid();
  if tg_op = 'INSERT' then
    if v_status = 'approved' and not v_can_approved then
      raise exception 'الخطة معتمدة؛ تعديلها للأدمن أو من اعتمدها فقط';
    end if;
    if v_status = 'pending' and not public.is_plan_manager() then
      raise exception 'الخطة قيد الاعتماد ومقفلة على المشرف';
    end if;
    if v_review = 'approved' and v_owner = auth.uid() and not public.is_plan_manager() then
      raise exception 'وافقت على هذه المسودة وهي بانتظار الاعتماد؛ تعديلها للأدمن أو صاحب صلاحية الاعتماد';
    end if;
    new.created_by := coalesce(new.created_by, auth.uid());
    return new;
  end if;
  new.plan_id := old.plan_id;
  new.supervisor_id := old.supervisor_id;
  new.created_by := old.created_by;
  new.created_at := old.created_at;
  new.updated_at := now();
  -- صاحب صلاحية الحذف/الإلغاء وحده (ليس صاحب الخطة ولا مديرها ولا معتمدها):
  -- يُسمح له فقط بتحويل الحالة إلى ملغاة، وبقية الحقول تُعاد كما كانت.
  if v_delete_perm and not public.is_admin() and not public.is_plan_manager()
     and v_owner <> auth.uid() and coalesce(v_approved_by, '00000000-0000-0000-0000-000000000000'::uuid) <> auth.uid() then
    if new.status is distinct from old.status and new.status <> 'cancelled' then
      raise exception 'صلاحية حذف أو إلغاء خطط الزيارات تسمح بالإلغاء فقط، لا بتغيير حالة أخرى';
    end if;
    new.school_name := old.school_name;
    new.wilayat := old.wilayat;
    new.specialist_name := old.specialist_name;
    new.visit_date := old.visit_date;
    new.visit_time := old.visit_time;
    new.goal := old.goal;
    new.notes := old.notes;
    new.linked_visit_id := old.linked_visit_id;
    return new;
  end if;
  if (v_status = 'approved' and not v_can_approved)
     or (v_status = 'pending' and not public.is_plan_manager())
     or (v_review = 'approved' and v_owner = auth.uid() and not public.is_plan_manager()) then
    new.school_name := old.school_name;
    new.wilayat := old.wilayat;
    new.specialist_name := old.specialist_name;
    new.visit_date := old.visit_date;
    new.visit_time := old.visit_time;
    new.goal := old.goal;
    new.notes := old.notes;
  end if;
  return new;
end; $$;
drop trigger if exists visit_plan_items_guard on public.visit_plan_items;
create trigger visit_plan_items_guard before insert or update or delete on public.visit_plan_items
  for each row execute function public.guard_visit_plan_item();

-- تحقق: يجب أن تظهر ثلاث قيم true
select
  exists(select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace
         where n.nspname='public' and p.proname='can_delete_visit_plan') as delete_plan_perm_ready,
  exists(select 1 from pg_policies where schemaname='public' and tablename='visit_plans'
         and policyname='visit_plans_delete' and qual ilike '%can_delete_visit_plan%') as delete_plan_policy_ready,
  exists(select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace
         where n.nspname='public' and p.proname='guard_visit_plan_item'
           and pg_get_functiondef(p.oid) ilike '%delete_visit_plan%') as delete_plan_guard_ready;
-- step37: رئيس قسم يمنح ويسحب صلاحيات المشرفين ضمن حدود يحددها الأدمن
-- آمن لإعادة التشغيل. يُشغَّل مرة واحدة في Supabase ← SQL Editor ← Run.
-- لا يحتوي أي أسرار. إدارة المستخدمين ومنح الصلاحيات وتحرير الإعدادات
-- والنسخ الاحتياطي لا تُفوَّض أبدًا لرئيس القسم.

-- 1) دور رئيس القسم + سقف الصلاحيات القابلة للمنح (يحدده الأدمن لكل رئيس قسم)
alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles add constraint profiles_role_check
  check (role in ('admin','department_head','senior','supervisor'));
alter table public.profiles add column if not exists grantable_permissions jsonb;

-- 2) has_perm: قالب رئيس القسم الافتراضي يشمل منح الصلاحيات
create or replace function public.has_perm(p text) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((
    select case
      when pr.role = 'admin' then true
      when not pr.is_active then false
      when pr.permissions ? p then coalesce((pr.permissions->>p)::boolean, false)
      when pr.role = 'department_head' then p in ('createVisit','editOwn','deleteOwn','viewTeam',
        'exportExcel','sharePdf','specialistEmail','activityLog','approve_visit_plan','grantPermissions')
      when pr.role = 'senior' then p in ('createVisit','editOwn','deleteOwn','viewTeam',
        'exportExcel','sharePdf','specialistEmail','activityLog','approve_visit_plan')
      when pr.role = 'supervisor' then p in ('createVisit','editOwn','deleteOwn',
        'exportExcel','sharePdf','specialistEmail')
      else false
    end
    from public.profiles pr where pr.id = auth.uid()), false);
$$;

-- 3) رئيس القسم مشرف على فريقه كالمشرف الأول
create or replace function public.is_team_lead_of(owner uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.profiles me
    join public.profiles member on member.team_lead_id = me.id
    where me.id = auth.uid() and me.role in ('senior','department_head') and me.is_active
      and member.id = owner);
$$;

-- 4) سقف المنح الفعلي للمستخدم الحالي (الافتراضي إن لم يحدده الأدمن بعد)
create or replace function public.my_grantable_perms() returns text[]
language sql stable security definer set search_path = public as $$
  select coalesce((
    select array(select x from jsonb_array_elements_text(
             coalesce(pr.grantable_permissions,
               '["createVisit","editOwn","deleteOwn","viewTeam","exportExcel","sharePdf","specialistEmail","approve_visit_plan","linkSupervisorSchools"]'::jsonb)) x
           where x not in ('manageUsers','grantPermissions','editConfig','backup'))
    from public.profiles pr where pr.id = auth.uid() and pr.is_active), array[]::text[]);
$$;
grant execute on function public.my_grantable_perms() to authenticated;

-- 5) قراءة الملفات: رئيس القسم يرى المشرفين فقط لعمله، إضافة للسابق
drop policy if exists profiles_select on public.profiles;
create policy profiles_select on public.profiles for select using (
  id = auth.uid() or public.is_admin() or public.is_team_lead_of(id)
  or public.has_perm('manageUsers') or public.has_perm('linkSupervisorSchools')
  or public.has_perm('importSupervisorSchools')
  or (public.has_perm('grantPermissions') and role = 'supervisor'));

-- 6) سياسة التحديث: رئيس القسم يحدّث صفوف المشرفين فقط (الحارس يقيّد الحقول)
drop policy if exists profiles_admin_update on public.profiles;
create policy profiles_admin_update on public.profiles for update
  using (public.has_perm('manageUsers') or id = auth.uid()
         or (public.has_perm('grantPermissions') and role = 'supervisor'
             and not coalesce(is_main_admin,false) and id <> auth.uid()))
  with check (public.has_perm('manageUsers') or id = auth.uid()
         or (public.has_perm('grantPermissions') and role = 'supervisor'
             and not coalesce(is_main_admin,false) and id <> auth.uid()));

-- 7) الحارس: الإنفاذ الحقيقي لحدود رئيس القسم
create or replace function public.guard_profile_update() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  v_ceiling text[];
  v_key text;
  v_old_eff boolean;
  v_known text[] := array['createVisit','editOwn','deleteOwn','viewTeam','viewAll','approve',
    'unapprove','deleteAny','referenceEdit','exportExcel','sharePdf','specialistEmail',
    'manageUsers','grantPermissions','viewPresence','editConfig','backup','trash','activityLog',
    'view_full_plan','manage_visit_plan','approve_visit_plan','delete_visit_plan',
    'linkSupervisorSchools','importSupervisorSchools'];
begin
  -- صف الأدمن الرئيسي لا يعدّله إلا هو نفسه
  if old.is_main_admin and auth.uid() is not null and auth.uid() <> old.id then
    new.email := old.email; new.full_name := old.full_name; new.role := old.role;
    new.is_active := old.is_active; new.phone := old.phone;
    new.team_lead_id := old.team_lead_id; new.monthly_target := old.monthly_target;
    new.permissions := old.permissions; new.also_supervisor := old.also_supervisor;
    new.grantable_permissions := old.grantable_permissions;
    new.must_change_password := old.must_change_password;
    new.is_main_admin := old.is_main_admin;
    return new;
  end if;
  if auth.uid() is not null and auth.uid() <> old.id then
    new.is_main_admin := old.is_main_admin;
  end if;
  -- غير الأدمن صاحب إدارة المستخدمين: لا تصعيد لنفسه ولا منح صلاحيات عليا لغيره
  if auth.uid() is not null and not public.is_admin() and public.has_perm('manageUsers') then
    if auth.uid() = old.id then
      new.role := old.role; new.is_active := old.is_active;
      new.permissions := old.permissions;
      new.grantable_permissions := old.grantable_permissions;
    else
      if new.role in ('admin','department_head') and old.role not in ('admin','department_head') then
        new.role := old.role;
      end if;
      foreach v_key in array array['manageUsers','grantPermissions','editConfig','backup'] loop
        if coalesce((new.permissions->>v_key)::boolean,false)
           and not coalesce((old.permissions->>v_key)::boolean,false) then
          new.permissions := jsonb_set(coalesce(new.permissions,'{}'::jsonb), array[v_key], 'false'::jsonb);
        end if;
      end loop;
      new.grantable_permissions := old.grantable_permissions;
    end if;
    return new;
  end if;
  if auth.uid() is not null and not public.has_perm('manageUsers') then
    -- رئيس القسم: مشرف غيره فقط، وحقل الصلاحيات فقط، وضمن سقفه فقط
    if public.has_perm('grantPermissions') and auth.uid() <> old.id
       and old.role = 'supervisor' and not coalesce(old.is_main_admin,false) then
      v_ceiling := public.my_grantable_perms();
      new.id := old.id; new.email := old.email; new.full_name := old.full_name;
      new.role := old.role; new.is_active := old.is_active; new.created_at := old.created_at;
      new.phone := old.phone; new.team_lead_id := old.team_lead_id;
      new.monthly_target := old.monthly_target; new.also_supervisor := old.also_supervisor;
      new.grantable_permissions := old.grantable_permissions;
      new.must_change_password := old.must_change_password;
      new.is_main_admin := old.is_main_admin;
      new.permissions := coalesce(new.permissions, '{}'::jsonb);
      foreach v_key in array v_known loop
        if not (v_key = any(v_ceiling)) then
          v_old_eff := case when old.permissions ? v_key
                            then coalesce((old.permissions->>v_key)::boolean,false)
                            else v_key in ('createVisit','editOwn','deleteOwn',
                                           'exportExcel','sharePdf','specialistEmail') end;
          new.permissions := jsonb_set(new.permissions, array[v_key], to_jsonb(v_old_eff));
        end if;
      end loop;
      return new;
    end if;
    if auth.uid() <> old.id then
      raise exception 'لا يمكنك تعديل ملف مستخدم آخر';
    end if;
    -- يُسمح للمستخدم بتعديل اسمه الظاهر وكلمة مروره فقط
    new.id := old.id; new.email := old.email; new.role := old.role;
    new.is_active := old.is_active; new.created_at := old.created_at;
    new.phone := old.phone; new.team_lead_id := old.team_lead_id;
    new.monthly_target := old.monthly_target; new.permissions := old.permissions;
    new.also_supervisor := old.also_supervisor;
    new.grantable_permissions := old.grantable_permissions;
    new.is_main_admin := old.is_main_admin;
    if new.must_change_password and not old.must_change_password then
      new.must_change_password := old.must_change_password;
    end if;
  end if;
  return new;
end; $$;
drop trigger if exists profiles_guard_update on public.profiles;
create trigger profiles_guard_update before update on public.profiles
  for each row execute function public.guard_profile_update();

notify pgrst, 'reload schema';

-- تحقق: يجب أن تظهر ثلاث قيم true
select
  exists(select 1 from pg_constraint where conname='profiles_role_check'
         and pg_get_constraintdef(oid) ilike '%department_head%') as dept_head_role_ready,
  exists(select 1 from information_schema.columns where table_schema='public'
         and table_name='profiles' and column_name='grantable_permissions') as grantable_ceiling_ready,
  exists(select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace
         where n.nspname='public' and p.proname='guard_profile_update'
           and pg_get_functiondef(p.oid) ilike '%grantPermissions%') as dept_head_guard_ready;
-- step38: صلاحية «تعديل أو حذف مسودات خطط المشرفين قبل الاعتماد» (edit_draft_plan)
-- للأدمن تلقائيًا أو من تُمنح له الصلاحية صراحة في profiles.permissions.
-- تعمل على المسودات فقط (status='draft')، لا المعتمدة ولا قيد الاعتماد.
-- آمن لإعادة التشغيل. يُشغَّل مرة واحدة في Supabase ← SQL Editor ← Run.
-- لا يحتوي أي أسرار.

-- 1) دالة الصلاحية
create or replace function public.can_edit_draft_plan() returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_active_user() and (public.is_admin() or public.has_perm('edit_draft_plan'));
$$;
grant execute on function public.can_edit_draft_plan() to authenticated;

-- 2) صاحب الصلاحية يرى خطط الجميع ليصل لمسوداتهم
create or replace function public.can_view_plan(owner uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_active_user() and (
    owner = auth.uid()
    or public.is_admin()
    or public.has_perm('view_full_plan')
    or public.has_perm('manage_visit_plan')
    or public.has_perm('approve_visit_plan')
    or public.has_perm('delete_visit_plan')
    or public.has_perm('edit_draft_plan')
    or (public.has_perm('viewTeam') and public.is_team_lead_of(owner)));
$$;

-- 3) حذف خطة: الصلاحية الجديدة على المسودات فقط، إضافة للسابق
drop policy if exists visit_plans_delete on public.visit_plans;
create policy visit_plans_delete on public.visit_plans for delete
  using (public.can_delete_visit_plan()
         or (public.can_edit_draft_plan() and status = 'draft')
         or (public.can_edit_plan(supervisor_id)
             and (status = 'draft' or public.is_plan_manager())));

-- 4) بنود المسودة: إضافة وتعديل وحذف بصلاحية المسودات، إضافة للسابق
drop policy if exists visit_plan_items_insert on public.visit_plan_items;
create policy visit_plan_items_insert on public.visit_plan_items for insert
  with check ((public.can_edit_plan(supervisor_id) or public.can_edit_draft_plan())
    and exists (
      select 1 from public.visit_plans p
      where p.id = plan_id and p.supervisor_id = supervisor_id
        and (p.status = 'draft'
             or (p.status = 'approved' and public.can_edit_approved_plan(p.id)
                 and public.can_edit_plan(supervisor_id)))));

drop policy if exists visit_plan_items_update on public.visit_plan_items;
create policy visit_plan_items_update on public.visit_plan_items for update
  using (public.can_delete_visit_plan() or public.can_edit_plan(supervisor_id)
         or (public.can_edit_draft_plan() and exists (
               select 1 from public.visit_plans p
               where p.id = plan_id and p.status = 'draft')))
  with check (public.can_delete_visit_plan() or public.can_edit_plan(supervisor_id)
         or (public.can_edit_draft_plan() and exists (
               select 1 from public.visit_plans p
               where p.id = plan_id and p.status = 'draft'
                 and p.supervisor_id = supervisor_id)));

drop policy if exists visit_plan_items_delete on public.visit_plan_items;
create policy visit_plan_items_delete on public.visit_plan_items for delete
  using (public.can_delete_visit_plan()
         or (public.can_edit_draft_plan() and exists (
               select 1 from public.visit_plans p
               where p.id = plan_id and p.status = 'draft'))
         or (public.can_edit_plan(supervisor_id) and exists (
               select 1 from public.visit_plans p where p.id = plan_id
                 and (p.status = 'draft'
                      or (p.status = 'approved' and public.can_edit_approved_plan(p.id))))));

notify pgrst, 'reload schema';

-- تحقق: يجب أن تظهر ثلاث قيم true
select
  exists(select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace
         where n.nspname='public' and p.proname='can_edit_draft_plan') as edit_draft_perm_ready,
  exists(select 1 from pg_policies where schemaname='public' and tablename='visit_plans'
         and policyname='visit_plans_delete' and qual ilike '%can_edit_draft_plan%') as edit_draft_plan_policy_ready,
  exists(select 1 from pg_policies where schemaname='public' and tablename='visit_plan_items'
         and policyname='visit_plan_items_update' and qual ilike '%can_edit_draft_plan%') as edit_draft_item_policy_ready;
-- step40: الزيارة خارج الخطة المعتمدة تُعلّق حتى اعتمادها ضمن الخطة (آمن لإعادة التشغيل)
alter table public.visits drop constraint if exists visits_status_check;
alter table public.visits add constraint visits_status_check
  check (status in ('draft','submitted','approved','suspended','rejected'));

create or replace function public.visit_in_approved_plan(p_sup uuid, p_school text, p_date date)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.visit_plan_items it
    join public.visit_plans pl on pl.id = it.plan_id
    where it.supervisor_id = p_sup and it.school_name = p_school
      and it.visit_date = p_date and it.status <> 'cancelled'
      and pl.status = 'approved');
$$;

create or replace function public.guard_visit_offplan() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  -- الأدمن وصاحب صلاحية الاعتماد يقرران الاعتماد/الرفض؛ غيرهما لا يفلت من التعليق
  if auth.uid() is not null and not public.is_admin()
     and not public.has_perm('approve') then
    if tg_op = 'INSERT' then
      if not public.visit_in_approved_plan(new.supervisor_id, new.school_name, new.visit_date) then
        new.status := 'suspended';
        new.approved_by := null; new.approved_at := null;
      end if;
    elsif old.status = 'suspended' then
      new.status := 'suspended';
    elsif (new.school_name is distinct from old.school_name
           or new.visit_date is distinct from old.visit_date)
          and not public.visit_in_approved_plan(new.supervisor_id, new.school_name, new.visit_date) then
      new.status := 'suspended';
      new.approved_by := null; new.approved_at := null;
    end if;
  end if;
  return new;
end; $$;
drop trigger if exists visits_zz_offplan_guard on public.visits;
create trigger visits_zz_offplan_guard before insert or update on public.visits
  for each row execute function public.guard_visit_offplan();

select
  exists(select 1 from pg_constraint where conname='visits_status_check'
    and pg_get_constraintdef(oid) ilike '%suspended%') as offplan_status_ok,
  exists(select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace
    where n.nspname='public' and p.proname='visit_in_approved_plan') as offplan_match_ok,
  exists(select 1 from pg_trigger where tgname='visits_zz_offplan_guard') as offplan_guard_ok;
