-- Bar POS cloud schema. Run once in the Supabase SQL editor of a NEW project.
-- Safe to re-run (idempotent). All data access goes through pb_* functions with a session token.
create extension if not exists pgcrypto with schema extensions;

create sequence if not exists pb_ver_seq;

create table if not exists pb_users(
  id uuid primary key default gen_random_uuid(),
  name text not null,
  role text not null check (role in ('owner','exec','partner','staff')),
  pin_hash text not null,
  created_at timestamptz default now(),
  active boolean default true);
create table if not exists pb_sessions(
  token text primary key,
  user_id uuid not null references pb_users(id) on delete cascade,
  created_at timestamptz default now(),
  last_seen timestamptz default now());
create table if not exists pb_attempts(ts timestamptz default now());
create table if not exists pb_settings(key text primary key, val text);
create table if not exists pb_docs(
  coll text not null, id text not null,
  data jsonb, ver bigint not null default nextval('pb_ver_seq'),
  deleted boolean not null default false,
  updated_by text, updated_at timestamptz default now(),
  primary key(coll,id));
create index if not exists pb_docs_ver on pb_docs(ver);

alter table pb_users enable row level security;
alter table pb_sessions enable row level security;
alter table pb_attempts enable row level security;
alter table pb_settings enable row level security;
alter table pb_docs enable row level security;
revoke all on pb_users, pb_sessions, pb_attempts, pb_settings, pb_docs from anon, authenticated, public;
revoke all on sequence pb_ver_seq from anon, authenticated, public;

insert into pb_settings(key,val) values ('chan', encode(extensions.gen_random_bytes(12),'hex')) on conflict do nothing;
insert into pb_settings(key,val) values ('tz','Asia/Bangkok') on conflict do nothing;

create or replace function pb_sess(tok text) returns pb_users language plpgsql security definer set search_path=public,extensions as $$
declare u pb_users;
begin
  select pb_users.* into u from pb_sessions s join pb_users on pb_users.id=s.user_id
   where s.token=tok and pb_users.active and s.last_seen > now()-interval '30 days';
  if u.id is null then raise exception 'ERR:session'; end if;
  update pb_sessions set last_seen=now() where token=tok and last_seen < now()-interval '10 minutes';
  return u;
end $$;

create or replace function pb_new_session(uid uuid) returns text language plpgsql security definer set search_path=public,extensions as $$
declare t text := encode(extensions.gen_random_bytes(24),'hex');
begin
  delete from pb_sessions where last_seen < now()-interval '30 days';
  insert into pb_sessions(token,user_id) values (t,uid); return t;
end $$;

create or replace function pb_pin_taken(p text, except_id uuid) returns boolean language sql security definer set search_path=public,extensions as $$
  select exists(select 1 from pb_users where active and (except_id is null or id<>except_id) and pin_hash = extensions.crypt(p, pin_hash));
$$;

create or replace function pb_user_json(u pb_users) returns jsonb language sql as $$
  select jsonb_build_object('id',u.id,'name',u.name,'role',u.role);
$$;

create or replace function pb_status() returns jsonb language sql security definer set search_path=public,extensions as $$
  select jsonb_build_object('has_owner', exists(select 1 from pb_users where role='owner' and active));
$$;

create or replace function pb_setup(p_name text, p_pin text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare u pb_users; rc text; tok text;
begin
  if exists(select 1 from pb_users where role='owner') then raise exception 'ERR:already'; end if;
  if p_pin !~ '^[0-9]{4}$' or coalesce(trim(p_name),'')='' then raise exception 'ERR:bad'; end if;
  rc := lpad((floor(random()*100000000))::bigint::text,8,'0');
  insert into pb_users(name,role,pin_hash) values (trim(p_name),'owner',extensions.crypt(p_pin, extensions.gen_salt('bf'))) returning * into u;
  insert into pb_settings(key,val) values ('recovery', extensions.crypt(rc, extensions.gen_salt('bf'))) on conflict (key) do update set val=excluded.val;
  tok := pb_new_session(u.id);
  return jsonb_build_object('token',tok,'user',pb_user_json(u),'recovery',rc,'chan',(select val from pb_settings where key='chan'));
end $$;

create or replace function pb_login(p_pin text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare u pb_users; n int; wait int;
begin
  delete from pb_attempts where ts < now()-interval '1 day';
  select count(*), coalesce(ceil(extract(epoch from (min(ts)+interval '5 minutes'-now()))),0) into n, wait from pb_attempts where ts > now()-interval '5 minutes';
  if n >= 6 then raise exception 'ERR:locked:%', wait; end if;
  if p_pin !~ '^[0-9]{4}$' then insert into pb_attempts default values; return jsonb_build_object('err','wrong'); end if;
  select * into u from pb_users where active and pin_hash = extensions.crypt(p_pin, pin_hash) limit 1;
  if u.id is null then insert into pb_attempts default values; return jsonb_build_object('err','wrong'); end if;
  delete from pb_attempts where true;
  return jsonb_build_object('token',pb_new_session(u.id),'user',pb_user_json(u),'chan',(select val from pb_settings where key='chan'));
end $$;

create or replace function pb_me(tok text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare u pb_users;
begin u := pb_sess(tok);
  return jsonb_build_object('user',pb_user_json(u),'chan',(select val from pb_settings where key='chan'));
end $$;

create or replace function pb_logout(tok text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
begin delete from pb_sessions where token=tok; return '{}'::jsonb; end $$;

create or replace function pb_recover(p_code text, p_pin text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare n int; o pb_users;
begin
  select count(*) into n from pb_attempts where ts > now()-interval '5 minutes';
  if n >= 6 then raise exception 'ERR:locked:60'; end if;
  if not exists(select 1 from pb_settings where key='recovery' and val = extensions.crypt(p_code,val)) then
    insert into pb_attempts default values; return jsonb_build_object('err','wrong'); end if;
  if p_pin !~ '^[0-9]{4}$' then raise exception 'ERR:bad'; end if;
  select * into o from pb_users where role='owner' and active order by created_at limit 1;
  if pb_pin_taken(p_pin,o.id) then raise exception 'ERR:pintaken'; end if;
  update pb_users set pin_hash=extensions.crypt(p_pin, extensions.gen_salt('bf')) where id=o.id;
  delete from pb_sessions where user_id=o.id; delete from pb_attempts where true;
  return '{}'::jsonb;
end $$;

create or replace function pb_users_list(tok text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare u pb_users;
begin u := pb_sess(tok);
  if u.role not in ('owner','exec') then raise exception 'ERR:forbidden'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id',id,'name',name,'role',role) order by created_at) from pb_users where active),'[]'::jsonb);
end $$;

create or replace function pb_user_save(tok text, p_id uuid, p_name text, p_role text, p_pin text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare u pb_users; t pb_users;
begin u := pb_sess(tok);
  if u.role not in ('owner','exec') then raise exception 'ERR:forbidden'; end if;
  if p_role not in ('exec','partner','staff') and not (p_id is not null) then raise exception 'ERR:role'; end if;
  if p_role='exec' and u.role<>'owner' then raise exception 'ERR:forbidden'; end if;
  if p_pin is not null and p_pin !~ '^[0-9]{4}$' then raise exception 'ERR:bad'; end if;
  if p_pin is not null and pb_pin_taken(p_pin,p_id) then raise exception 'ERR:pintaken'; end if;
  if p_id is null then
    if p_pin is null or coalesce(trim(p_name),'')='' then raise exception 'ERR:bad'; end if;
    insert into pb_users(name,role,pin_hash) values (trim(p_name),p_role,extensions.crypt(p_pin, extensions.gen_salt('bf')));
  else
    select * into t from pb_users where id=p_id and active;
    if t.id is null then raise exception 'ERR:nouser'; end if;
    if t.role='owner' and u.role<>'owner' then raise exception 'ERR:forbidden'; end if;
    if t.role='exec' and t.id<>u.id and u.role<>'owner' then raise exception 'ERR:forbidden'; end if;
    if p_pin is not null then
      update pb_users set pin_hash=extensions.crypt(p_pin, extensions.gen_salt('bf')) where id=p_id;
      delete from pb_sessions where user_id=p_id and token<>tok;
    end if;
    if p_name is not null and trim(p_name)<>'' then update pb_users set name=trim(p_name) where id=p_id; end if;
  end if;
  return pb_users_list(tok);
end $$;

create or replace function pb_user_del(tok text, p_id uuid) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare u pb_users; t pb_users;
begin u := pb_sess(tok);
  if u.role not in ('owner','exec') then raise exception 'ERR:forbidden'; end if;
  select * into t from pb_users where id=p_id and active;
  if t.id is null or t.role='owner' then raise exception 'ERR:forbidden'; end if;
  if t.role='exec' and u.role<>'owner' then raise exception 'ERR:forbidden'; end if;
  update pb_users set active=false where id=p_id; delete from pb_sessions where user_id=p_id;
  return pb_users_list(tok);
end $$;

create or replace function pb_pull(tok text, since bigint) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare u pb_users; lim text; res jsonb; mx bigint;
begin u := pb_sess(tok);
  lim := to_char(((now() at time zone (select val from pb_settings where key='tz'))::date - 3),'YYYY-MM-DD');
  select coalesce(jsonb_agg(jsonb_build_object('coll',coll,'id',id,'data',data,'ver',ver,'del',deleted) order by ver),'[]'::jsonb), coalesce(max(ver),since)
    into res, mx from (
      select * from pb_docs d where ver>since
        and (u.role<>'staff' or (
             (coll in ('sales','exp') and coalesce(data->>'date','9999')>=lim)
          or (coll='closed' and id>=lim)
          or (coll in ('rec','float') and id>=lim)
          or coll not in ('sales','exp','closed','rec','float','audit')))
      order by ver limit 2000) x;
  return jsonb_build_object('docs',res,'max',mx,'more',(select exists(select 1 from pb_docs where ver>mx)));
end $$;

create or replace function pb_push(tok text, changes jsonb) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare u pb_users; c jsonb; v_coll text; v_id text; op text; cur jsonb; n int:=0; ok boolean;
begin u := pb_sess(tok);
  if u.role='partner' then raise exception 'ERR:readonly'; end if;
  for c in select * from jsonb_array_elements(changes) loop
    v_coll := c->>'coll'; v_id := c->>'id'; op := coalesce(c->>'op','set');
    if u.role='staff' then
      if v_coll='sales' and (op<>'set' or exists(select 1 from pb_docs d where d.coll='sales' and d.id=v_id and not d.deleted and d.data is distinct from c->'data')) then
        raise exception 'ERR:forbidden:sales';  -- staff may add new sales, never change or delete existing ones
      end if;
      ok := v_coll in ('open','sales','rec','float')
         or (v_coll='ing' and op='inc')
         or (v_coll='tables' and (op='del' or (c->'data'->>'tmp')='true'));
      if not ok then raise exception 'ERR:forbidden:%', v_coll; end if;
    end if;
    if op='inc' then
      update pb_docs set data = jsonb_set(data,'{stock}', to_jsonb(coalesce((data->>'stock')::numeric,0) + (c->>'delta')::numeric)), ver=nextval('pb_ver_seq'), updated_by=u.name, updated_at=now()
       where coll=v_coll and pb_docs.id=v_id and not deleted;
    elsif op='del' then
      insert into pb_docs(coll,id,data,deleted,updated_by) values (v_coll,v_id,null,true,u.name)
      on conflict (coll,id) do update set data=null, deleted=true, ver=nextval('pb_ver_seq'), updated_by=u.name, updated_at=now();
    else
      insert into pb_docs(coll,id,data,deleted,updated_by) values (v_coll,v_id,c->'data',false,u.name)
      on conflict (coll,id) do update set data=excluded.data, deleted=false, ver=nextval('pb_ver_seq'), updated_by=u.name, updated_at=now();
    end if;
    n := n+1;
  end loop;
  return jsonb_build_object('n',n);
end $$;

revoke all on function pb_sess(text), pb_new_session(uuid), pb_pin_taken(text,uuid), pb_user_json(pb_users) from public, anon, authenticated;
grant execute on function pb_status(), pb_setup(text,text), pb_login(text), pb_me(text), pb_logout(text), pb_recover(text,text),
  pb_users_list(text), pb_user_save(text,uuid,text,text,text), pb_user_del(text,uuid), pb_pull(text,bigint), pb_push(text,jsonb) to anon, authenticated;
