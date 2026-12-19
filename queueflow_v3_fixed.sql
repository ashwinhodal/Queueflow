begin;
create table if not exists public.queue_sessions(id uuid primary key default gen_random_uuid(), label text not null, opened_at timestamptz not null default now(), closed_at timestamptz);
create unique index if not exists qf_one_session on public.queue_sessions ((1)) where closed_at is null;
create table if not exists public.queue_services(name text primary key, active boolean not null default true);
insert into public.queue_services(name) values ('General Enquiry'),('Billing'),('Customer Support') on conflict do nothing;
insert into public.queue_sessions(label) select 'Initial session' where not exists(select 1 from public.queue_sessions);
alter table public.tickets add column if not exists session_id uuid references public.queue_sessions(id);
update public.tickets set session_id=(select id from public.queue_sessions order by opened_at limit 1) where session_id is null;
alter table public.tickets alter column session_id set not null;
alter table public.queue_sessions enable row level security;
alter table public.queue_services enable row level security;
revoke all on public.queue_sessions, public.queue_services from public,anon,authenticated;
grant select on public.queue_sessions to authenticated;
grant select on public.queue_services to anon,authenticated;
drop policy if exists qf_sessions_read on public.queue_sessions;
create policy qf_sessions_read on public.queue_sessions for select to authenticated using(public.is_queue_staff());
drop policy if exists qf_services_public on public.queue_services;
create policy qf_services_public on public.queue_services for select to anon,authenticated using(active);
drop policy if exists qf_services_staff on public.queue_services;
create policy qf_services_staff on public.queue_services for select to authenticated using(public.is_queue_staff());
create or replace view public.queue_public as select id,token_number,service,status,created_at from public.tickets where status <> 'cancelled' and session_id=(select id from public.queue_sessions where closed_at is null);
create or replace function public.customer_create_ticket(p_name text,p_service text,p_cancel_code text)
returns table(ticket_id uuid,token_number text) language plpgsql security definer set search_path=public,extensions as $$
declare new_id uuid:=gen_random_uuid(); next_num bigint; new_token text; sid uuid;
begin
 perform pg_advisory_xact_lock(821703);
 select id into sid from public.queue_sessions where closed_at is null;
 if sid is null then raise exception 'Queue is closed'; end if;
 if p_name is null or length(trim(p_name)) not between 1 and 50 then raise exception 'Enter a valid name'; end if;
 if not exists(select 1 from public.queue_services where name=p_service and active) then raise exception 'Invalid service'; end if;
 if p_cancel_code is null or length(p_cancel_code)<40 then raise exception 'Invalid cancellation code'; end if;
 next_num:=nextval('public.queueflow_token_seq');
 new_token:=case p_service when 'Billing' then 'B' when 'Customer Support' then 'C' when 'General Enquiry' then 'A' else 'S' end || lpad(next_num::text,greatest(3,length(next_num::text)),'0');
 insert into public.tickets(id,token_number,customer_name,service,status,created_at,session_id) values(new_id,new_token,trim(p_name),p_service,'waiting',now(),sid);
 insert into public.ticket_cancel_codes(ticket_id,code_hash) values(new_id,encode(digest(p_cancel_code,'sha256'),'hex'));
 return query select new_id,new_token;
end $$;
create or replace function public.staff_session(p_label text,p_close boolean) returns void language plpgsql security definer set search_path=public as $$
begin
 if not public.is_queue_staff() then raise exception 'Staff access required'; end if;
 perform pg_advisory_xact_lock(821703);
 if p_close then
 if exists(select 1 from public.tickets where status in ('waiting','serving')) then raise exception 'Finish or cancel all active tokens first'; end if;
 update public.queue_sessions set closed_at=now() where closed_at is null;
 else
 if p_label is null or length(trim(p_label)) not between 1 and 80 then raise exception 'Enter a session name'; end if;
 if exists(select 1 from public.queue_sessions where closed_at is null) then raise exception 'Close current session first'; end if;
 insert into public.queue_sessions(label) values(trim(p_label));
 end if;
end $$;
create or replace function public.staff_service(p_name text,p_active boolean) returns void language plpgsql security definer set search_path=public as $$
begin
 if not public.is_queue_staff() then raise exception 'Staff access required'; end if;
 perform pg_advisory_xact_lock(821703);
 if p_name is null or length(trim(p_name)) not between 1 and 60 then raise exception 'Enter a valid service name'; end if;
 insert into public.queue_services(name,active) values(trim(p_name),p_active) on conflict(name) do update set active=excluded.active;
end $$;
create or replace function public.staff_analytics() returns jsonb language plpgsql security definer set search_path=public as $$
begin
 if not public.is_queue_staff() then raise exception 'Staff access required'; end if;
 return jsonb_build_object('days',(select coalesce(jsonb_agg(x order by x."day" desc),'[]') from (select (created_at at time zone 'Asia/Kolkata')::date as "day",count(*) total,count(*) filter(where status='completed') completed,count(*) filter(where status='cancelled') cancelled from public.tickets group by 1) x),'services',(select coalesce(jsonb_agg(x),'[]') from (select service,count(*) total from public.tickets group by 1 order by 2 desc) x),'hours',(select coalesce(jsonb_agg(x),'[]') from (select extract(hour from created_at at time zone 'Asia/Kolkata') as "hour",count(*) total from public.tickets group by 1 order by 1) x),'sessions',(select coalesce(jsonb_agg(x order by opened_at desc),'[]') from (select s.id,s.label,s.opened_at,s.closed_at,count(t.id) total,count(t.id) filter(where t.status='completed') completed,count(t.id) filter(where t.status='cancelled') cancelled from public.queue_sessions s left join public.tickets t on t.session_id=s.id group by s.id) x));
end $$;
revoke all on function public.staff_session(text,boolean),public.staff_service(text,boolean),public.staff_analytics() from public,anon,authenticated;
grant execute on function public.staff_session(text,boolean),public.staff_service(text,boolean),public.staff_analytics() to authenticated;
commit;
