-- EASY REMOTE ACCESS: GROUPS MIGRATION
-- Run this entire file in Supabase SQL Editor after the original ERA base schema
-- (profiles, organizations, organization_members, and devices) has been installed.
-- Re-runnable. No invitation-code join flow is created by this migration.

-- Device codes are registered to accounts so group admins can request membership.
alter table public.devices add column if not exists connection_code text;
alter table public.devices alter column organization_id drop not null;
-- A device can be associated with multiple groups. Keep organization_id as a
-- legacy primary-group field for compatibility with older clients.
create table if not exists public.organization_devices (
  organization_id uuid not null references public.organizations(id) on delete cascade,
  device_id uuid not null references public.devices(id) on delete cascade,
  added_at timestamptz not null default now(),
  primary key (organization_id,device_id)
);
insert into public.organization_devices(organization_id,device_id)
select organization_id,id from public.devices where organization_id is not null
on conflict do nothing;
alter table public.organization_devices enable row level security;
drop policy if exists "group members and device owners view device group links" on public.organization_devices;
create policy "group members view device group links"
on public.organization_devices for select to authenticated using (
  exists(select 1 from public.organization_members m
    where m.organization_id=organization_devices.organization_id and m.user_id=auth.uid())
);
revoke insert,update,delete on public.organization_devices from anon,authenticated;
grant select on public.organization_devices to authenticated;
alter table public.profiles add column if not exists username text;

-- Make sure new username-only Supabase accounts have a matching profile row.
create or replace function public.era_handle_new_user_profile()
returns trigger language plpgsql security definer set search_path=public as $$
declare v_username text;
begin
  v_username := lower(coalesce(nullif(new.raw_user_meta_data->>'username',''), split_part(coalesce(new.email,''),'@',1)));
  insert into public.profiles(id,username) values(new.id,v_username)
  on conflict (id) do update set username=coalesce(public.profiles.username,excluded.username);
  return new;
end; $$;
drop trigger if exists on_auth_user_created on auth.users;
drop trigger if exists era_auth_user_profile on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute function public.era_handle_new_user_profile();
insert into public.profiles(id,username)
select u.id,lower(coalesce(nullif(u.raw_user_meta_data->>'username',''),split_part(coalesce(u.email,''),'@',1)))
from auth.users u
on conflict (id) do update set username=coalesce(public.profiles.username,excluded.username);

-- Remove obsolete invite-code and old device-join RPCs/tables.
drop function if exists public.create_invitation(uuid,text);
drop function if exists public.create_invitation(text,uuid);
drop function if exists public.accept_invitation(text);
drop function if exists public.join_organization_by_slug(text);
drop function if exists public.request_device_join(uuid,text);
drop function if exists public.request_device_join(text,uuid);
drop function if exists public.review_device_join_request(uuid,boolean);
drop table if exists public.era_organization_invites cascade;
drop table if exists public.era_device_join_requests cascade;

-- A per-extension secret authenticates private request polling. It is stored in a
-- separate table with no client SELECT policy, never in the group-visible devices table.
create table if not exists public.era_device_secrets (
  device_id uuid primary key references public.devices(id) on delete cascade,
  secret text not null,
  updated_at timestamptz not null default now()
);
alter table public.era_device_secrets enable row level security;
revoke all on public.era_device_secrets from anon,authenticated;


-- Every extension can announce its own connection code before its owner creates
-- an ERA account. The random per-install secret proves the request came from
-- that extension, not from someone who merely knows the public connection link.
create table if not exists public.era_device_endpoints (
  connection_code text primary key check(connection_code ~ '^[0-9A-HJKMNP-TV-Z]{10}$'),
  device_secret text not null,
  device_name text not null default 'Browser device',
  owner_id uuid references auth.users(id) on delete set null,
  device_id uuid references public.devices(id) on delete set null,
  approved_group_id uuid references public.organizations(id) on delete set null,
  last_seen_at timestamptz not null default now()
);
alter table public.era_device_endpoints enable row level security;
revoke all on public.era_device_endpoints from anon,authenticated;

create or replace function public.register_device_endpoint(p_connection_code text,p_device_secret text,p_device_name text default 'Browser device')
returns boolean language plpgsql security definer set search_path=public as $$
declare v_code text;
begin
  v_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g'));
  if v_code !~ '^[0-9A-HJKMNP-TV-Z]{10}$' then raise exception 'Invalid connection code'; end if;
  if coalesce(length(p_device_secret),0)<40 or p_device_secret !~ '^[A-Za-z0-9_-]+$' then raise exception 'Invalid extension secret'; end if;
  insert into public.era_device_endpoints(connection_code,device_secret,device_name,last_seen_at)
  values(v_code,p_device_secret,left(coalesce(nullif(trim(p_device_name),''),'Browser device'),80),now())
  on conflict(connection_code) do update set
    device_name=excluded.device_name,last_seen_at=now()
  where public.era_device_endpoints.device_secret=excluded.device_secret;
  if not found then raise exception 'This connection code is already registered by a different extension'; end if;
  return true;
end; $$;

-- Register a device code and its extension-only secret to the signed-in account.
drop function if exists public.register_my_device(text,text);
drop function if exists public.register_my_device(text,text,text);
create function public.register_my_device(p_device_name text,p_connection_code text,p_device_secret text)
returns uuid language plpgsql security definer set search_path=public as $$
declare v_code text; v_id uuid; v_group uuid;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  v_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g'));
  if v_code !~ '^[0-9A-HJKMNP-TV-Z]{10}$' then raise exception 'Connection ID must be 10 valid characters'; end if;
  if coalesce(length(p_device_secret),0)<40 or p_device_secret !~ '^[A-Za-z0-9_-]+$' then raise exception 'The extension device secret is missing. Reload the site with the extension enabled.'; end if;
  if length(trim(coalesce(p_device_name,'')))=0 then raise exception 'Device name is required'; end if;
  if exists(select 1 from public.devices where connection_code=v_code and owner_id<>auth.uid()) then raise exception 'That connection ID is already registered to another account'; end if;
  select id into v_id from public.devices where connection_code=v_code and owner_id=auth.uid() limit 1;
  if v_id is null then
    insert into public.devices(organization_id,owner_id,device_name,connection_code)
    values(null,auth.uid(),trim(p_device_name),v_code) returning id into v_id;
  else
    update public.devices set device_name=trim(p_device_name) where id=v_id;
  end if;
  insert into public.era_device_secrets(device_id,secret,updated_at) values(v_id,p_device_secret,now())
  on conflict(device_id) do update set secret=excluded.secret,updated_at=now();
  insert into public.era_device_endpoints(connection_code,device_secret,device_name,owner_id,device_id,last_seen_at)
  values(v_code,p_device_secret,trim(p_device_name),auth.uid(),v_id,now())
  on conflict(connection_code) do update set device_name=excluded.device_name,owner_id=excluded.owner_id,device_id=excluded.device_id,last_seen_at=now()
  where public.era_device_endpoints.device_secret=excluded.device_secret;
  if not found then raise exception 'This connection code is registered to a different extension'; end if;
  select approved_group_id into v_group from public.era_device_endpoints where connection_code=v_code and device_secret=p_device_secret;
  if v_group is not null then
    if not exists(select 1 from public.organization_members where organization_id=v_group and user_id=auth.uid()) then
      insert into public.organization_members(organization_id,user_id,role) values(v_group,auth.uid(),'member') on conflict(organization_id,user_id) do nothing;
    end if;
    if exists(select 1 from public.organization_members where organization_id=v_group and user_id=auth.uid() and role='member') then
      insert into public.era_group_member_consents(group_id,user_id,consented_at) values(v_group,auth.uid(),now()) on conflict(group_id,user_id) do update set consented_at=now();
    end if;
    insert into public.organization_devices(organization_id,device_id)
      select v_group,v_id where exists(select 1 from public.organization_members where organization_id=v_group and user_id=auth.uid())
      on conflict do nothing;
    update public.devices set organization_id=coalesce(organization_id,v_group) where id=v_id;
    update public.era_device_endpoints set approved_group_id=null where connection_code=v_code;
  end if;
  return v_id;
end; $$;

-- Create a group and make its creator an admin.
drop function if exists public.create_group(text,text);
create function public.create_group(p_group_name text,p_group_slug text)
returns uuid language plpgsql security definer set search_path=public as $$
declare v_id uuid; v_name text; v_slug text;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  v_name=trim(coalesce(p_group_name,'')); v_slug=lower(trim(coalesce(p_group_slug,'')));
  if length(v_name)<2 or length(v_name)>60 then raise exception 'Group name must be 2–60 characters'; end if;
  if v_slug !~ '^[a-z0-9]+(-[a-z0-9]+)*$' or length(v_slug)>40 then raise exception 'Invalid group address'; end if;
  if exists(select 1 from public.organizations where slug=v_slug) then raise exception 'That group address is already in use. Choose a different group name.'; end if;
  insert into public.organizations(name,slug,created_by) values(v_name,v_slug,auth.uid()) returning id into v_id;
  insert into public.organization_members(organization_id,user_id,role) values(v_id,auth.uid(),'admin');
  return v_id;
end; $$;

-- A member's one-time consent applies to all admins in that group.
create table if not exists public.era_group_member_consents (
  group_id uuid not null references public.organizations(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  consented_at timestamptz not null default now(),
  primary key(group_id,user_id)
);
alter table public.era_group_member_consents enable row level security;
revoke all on public.era_group_member_consents from anon,authenticated;

drop function if exists public.get_my_group_consent(uuid);
create function public.get_my_group_consent(p_group_id uuid)
returns boolean language sql stable security definer set search_path=public as $$
  select exists(select 1 from public.era_group_member_consents c join public.organization_members m on m.organization_id=c.group_id and m.user_id=c.user_id where c.group_id=p_group_id and c.user_id=auth.uid() and m.role='member');
$$;

-- Opening /group-slug leads to an explicit consent screen; the join RPC requires consent.
drop function if exists public.join_group_by_slug(text);
drop function if exists public.join_group_by_slug(text,boolean);
create function public.join_group_by_slug(p_slug text,p_approve_admin_access boolean)
returns uuid language plpgsql security definer set search_path=public as $$
declare v_group_id uuid;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if p_approve_admin_access is distinct from true then raise exception 'Review and approve the group access notice before joining'; end if;
  select id into v_group_id from public.organizations where slug=lower(trim(p_slug));
  if v_group_id is null then raise exception 'Group not found'; end if;
  insert into public.organization_members(organization_id,user_id,role)
  values(v_group_id,auth.uid(),'member') on conflict(organization_id,user_id) do nothing;
  insert into public.era_group_member_consents(group_id,user_id,consented_at)
  values(v_group_id,auth.uid(),now()) on conflict(group_id,user_id) do update set consented_at=now();
  insert into public.organization_devices(organization_id,device_id)
  select v_group_id,id from public.devices where owner_id=auth.uid()
  on conflict do nothing;
  update public.devices set organization_id=coalesce(organization_id,v_group_id)
  where owner_id=auth.uid() and organization_id is null;
  return v_group_id;
end; $$;

-- Attach a registered device to a group the current account has joined.
drop function if exists public.attach_my_device_to_group(uuid,text);
create function public.attach_my_device_to_group(p_group_id uuid,p_connection_code text)
returns boolean language plpgsql security definer set search_path=public as $$
declare v_code text;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if not exists(select 1 from public.organization_members where organization_id=p_group_id and user_id=auth.uid()) then raise exception 'Join this group first'; end if;
  v_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g'));
  insert into public.organization_devices(organization_id,device_id)
  select p_group_id,id from public.devices where owner_id=auth.uid() and connection_code=v_code
  on conflict do nothing;
  update public.devices set organization_id=coalesce(organization_id,p_group_id)
  where owner_id=auth.uid() and connection_code=v_code;
  if not found then raise exception 'Register this device to your account first'; end if;
  return true;
end; $$;

-- Group requests are private. The extension polls them over HTTPS using the
-- device secret; no approval token or admin credential is sent over the public relay.
create table if not exists public.era_group_join_requests (
  id uuid primary key default gen_random_uuid(),
  group_id uuid not null references public.organizations(id) on delete cascade,
  requested_by uuid not null references auth.users(id) on delete cascade,
  device_id uuid references public.devices(id) on delete set null,
  connection_code text not null,
  status text not null default 'pending' check(status in ('pending','approved','declined','expired')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default(now()+interval '2 minutes'),
  reviewed_at timestamptz
);
-- Upgrade earlier drafts: an extension code can receive a request before an account/device is registered.
alter table public.era_group_join_requests alter column device_id drop not null;
alter table public.era_group_join_requests drop column if exists token;
alter table public.era_group_join_requests enable row level security;
drop policy if exists "requesting group admins view their group join requests" on public.era_group_join_requests;
create policy "requesting group admins view their group join requests" on public.era_group_join_requests
for select to authenticated using(requested_by=auth.uid());
revoke all on public.era_group_join_requests from anon,authenticated;
grant select(id,status) on public.era_group_join_requests to authenticated;

create table if not exists public.era_group_admin_connect_requests (
  id uuid primary key default gen_random_uuid(),
  group_id uuid not null references public.organizations(id) on delete cascade,
  admin_user_id uuid not null references auth.users(id) on delete cascade,
  device_id uuid not null references public.devices(id) on delete cascade,
  viewer_id text not null,
  status text not null default 'pending' check(status in ('pending','approved','declined','expired')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default(now()+interval '2 minutes'),
  reviewed_at timestamptz
);
alter table public.era_group_admin_connect_requests enable row level security;
revoke all on public.era_group_admin_connect_requests from anon,authenticated;
create index if not exists era_group_join_requests_device_status_idx on public.era_group_join_requests(device_id,status,expires_at);
create index if not exists era_group_join_requests_code_status_idx on public.era_group_join_requests(connection_code,status,expires_at);
create index if not exists era_group_admin_requests_device_status_idx on public.era_group_admin_connect_requests(device_id,status,expires_at);

-- Drop the ticket-based prototype; admin connect requests now stay in the private DB.
drop function if exists public.create_group_admin_connect_ticket(uuid,uuid);
drop function if exists public.consume_group_admin_connect_ticket(text,text);
drop table if exists public.era_group_admin_tickets cascade;
drop function if exists public.approve_group_join_request(uuid,text);
drop function if exists public.decline_group_join_request(uuid,text);

drop function if exists public.request_group_member_by_code(uuid,text);
create function public.request_group_member_by_code(p_group_id uuid,p_connection_code text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare v_code text; v_endpoint public.era_device_endpoints%rowtype; v_device public.devices%rowtype; v_id uuid;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if not exists(select 1 from public.organization_members where organization_id=p_group_id and user_id=auth.uid() and role='admin') then raise exception 'Only group admins can add members'; end if;
  v_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g'));
  if v_code !~ '^[0-9A-HJKMNP-TV-Z]{10}$' then raise exception 'Enter a valid 10-character connection code or share link'; end if;
  select * into v_endpoint from public.era_device_endpoints where connection_code=v_code and last_seen_at>now()-interval '3 minutes';
  if not found then raise exception 'That connection code has not checked in with the Easy Remote Access extension recently. Ask the person to open the extension once, then retry.'; end if;
  select * into v_device from public.devices where connection_code=v_code limit 1;
  -- Existing members may register additional devices in the same group.
  -- A device may be attached to more than one group.
  if exists(select 1 from public.era_group_join_requests where connection_code=v_code and group_id=p_group_id and status='pending' and expires_at>now()) then raise exception 'A request for this connection is already pending'; end if;
  insert into public.era_group_join_requests(group_id,requested_by,device_id,connection_code)
  values(p_group_id,auth.uid(),v_device.id,v_code) returning id into v_id;
  return jsonb_build_object('request_id',v_id);
end; $$;

-- The device extension responds directly using its private device secret.
drop function if exists public.respond_device_group_join_request(text,text,uuid,boolean);
create function public.respond_device_group_join_request(p_connection_code text,p_device_secret text,p_request_id uuid,p_approve boolean)
returns jsonb language plpgsql security definer set search_path=public as $$
declare v_code text; v_endpoint public.era_device_endpoints%rowtype; v_req public.era_group_join_requests%rowtype; v_device public.devices%rowtype; v_needs_account boolean:=true; v_slug text;
begin
  v_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g'));
  select * into v_endpoint from public.era_device_endpoints where connection_code=v_code and device_secret=p_device_secret for update;
  if not found then raise exception 'This extension is not registered to this connection code'; end if;
  update public.era_device_endpoints set last_seen_at=now() where connection_code=v_code;
  select * into v_req from public.era_group_join_requests where id=p_request_id and connection_code=v_code and status='pending' and expires_at>now() for update;
  if not found then raise exception 'This group request expired or was already handled'; end if;
  if not exists(select 1 from public.organization_members where organization_id=v_req.group_id and user_id=v_req.requested_by and role='admin') then
    update public.era_group_join_requests set status='declined',reviewed_at=now() where id=v_req.id;
    return jsonb_build_object('approved',false);
  end if;
  if p_approve then
    select * into v_device from public.devices where connection_code=v_code limit 1;
    if found and v_device.owner_id is not null then
      if exists(select 1 from public.organization_members where organization_id=v_req.group_id and user_id=v_device.owner_id and role='admin') then
        raise exception 'This account is already an admin in this group';
      end if;
      insert into public.organization_members(organization_id,user_id,role) values(v_req.group_id,v_device.owner_id,'member') on conflict(organization_id,user_id) do nothing;
      insert into public.era_group_member_consents(group_id,user_id,consented_at) values(v_req.group_id,v_device.owner_id,now()) on conflict(group_id,user_id) do update set consented_at=now();
      insert into public.organization_devices(organization_id,device_id) values(v_req.group_id,v_device.id) on conflict do nothing;
      update public.devices set organization_id=coalesce(organization_id,v_req.group_id) where id=v_device.id;
      update public.era_device_endpoints set owner_id=v_device.owner_id,device_id=v_device.id,approved_group_id=null where connection_code=v_code;
      v_needs_account:=false;
    else
      -- The person approved on the extension before making an account. Keep the
      -- approval pending until they sign in; register_my_device claims it safely.
      update public.era_device_endpoints set approved_group_id=v_req.group_id where connection_code=v_code;
    end if;
    update public.era_group_join_requests set status='approved',reviewed_at=now() where id=v_req.id;
    select slug into v_slug from public.organizations where id=v_req.group_id;
  else
    update public.era_group_join_requests set status='declined',reviewed_at=now() where id=v_req.id;
    return jsonb_build_object('approved',false);
  end if;
  return jsonb_build_object('approved',true,'needs_account',v_needs_account,'group_slug',v_slug);
end; $$;

-- Create a DB-side admin connection request. The viewer waits on its normal relay
-- topic; the target extension discovers the request through its private poll.
drop function if exists public.create_group_admin_connect_request(uuid,uuid,text);
create function public.create_group_admin_connect_request(p_group_id uuid,p_device_id uuid,p_viewer_id text)
returns uuid language plpgsql security definer set search_path=public as $$
declare v_id uuid;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if p_viewer_id !~ '^[A-Za-z0-9]{6,16}$' then raise exception 'Invalid viewer session ID'; end if;
  if not exists(select 1 from public.organization_members where organization_id=p_group_id and user_id=auth.uid() and role='admin') then raise exception 'Only group admins can request admin connections'; end if;
  if not exists(select 1 from public.devices d join public.organization_devices od on od.device_id=d.id and od.organization_id=p_group_id join public.organization_members m on m.organization_id=p_group_id and m.user_id=d.owner_id where d.id=p_device_id and m.role='member') then raise exception 'Admin connections are allowed only to member devices'; end if;
  if not exists(select 1 from public.era_device_secrets where device_id=p_device_id) then raise exception 'This device extension is not registered for secure group requests yet. Ask the owner to register this device from the Groups page.'; end if;
  insert into public.era_group_admin_connect_requests(group_id,admin_user_id,device_id,viewer_id)
  values(p_group_id,auth.uid(),p_device_id,p_viewer_id) returning id into v_id;
  return v_id;
end; $$;

-- Poll both request types after verifying the per-extension secret.
drop function if exists public.poll_device_pending_requests(text,text);
create function public.poll_device_pending_requests(p_connection_code text,p_device_secret text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare v_code text; v_endpoint public.era_device_endpoints%rowtype; v_device public.devices%rowtype; v_group jsonb; v_admin jsonb; v_consents jsonb;
begin
  v_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g'));
  select * into v_endpoint from public.era_device_endpoints where connection_code=v_code and device_secret=p_device_secret for update;
  if not found then raise exception 'This extension is not registered to this connection code'; end if;
  update public.era_device_endpoints set last_seen_at=now() where connection_code=v_code;
  if v_endpoint.device_id is not null then
    update public.devices set is_online=true,last_seen_at=now() where id=v_endpoint.device_id;
  end if;
  update public.era_group_join_requests set status='expired' where connection_code=v_code and status='pending' and expires_at<=now();
  update public.era_group_join_requests r set status='declined',reviewed_at=now()
    where r.connection_code=v_code and r.status='pending'
      and not exists(select 1 from public.organization_members m where m.organization_id=r.group_id and m.user_id=r.requested_by and m.role='admin');
  select coalesce(jsonb_agg(jsonb_build_object(
    'request_id',r.id,'group_id',r.group_id,'group_slug',o.slug,'group_name',o.name,
    'admin_id',replace(r.requested_by::text,'-',''),'admin_name',coalesce(p.username,'Group admin')
  )),'[]'::jsonb) into v_group
  from public.era_group_join_requests r join public.organizations o on o.id=r.group_id
  left join public.profiles p on p.id=r.requested_by
  where r.connection_code=v_code and r.status='pending' and r.expires_at>now();
  v_admin='[]'::jsonb;v_consents='[]'::jsonb;
  if v_endpoint.device_id is not null then
    select * into v_device from public.devices where id=v_endpoint.device_id;
    update public.era_group_admin_connect_requests set status='expired' where device_id=v_device.id and status='pending' and expires_at<=now();
    update public.era_group_admin_connect_requests r set status='declined',reviewed_at=now()
    where r.device_id=v_device.id and r.status='pending' and (
      not exists(select 1 from public.organization_members m where m.organization_id=r.group_id and m.user_id=r.admin_user_id and m.role='admin')
      or not exists(select 1 from public.organization_members m where m.organization_id=r.group_id and m.user_id=v_device.owner_id and m.role='member')
    );
    select coalesce(jsonb_agg(jsonb_build_object(
      'request_id',r.id,'vid',r.viewer_id,'group_id',r.group_id,'group_slug',o.slug,'group_name',o.name,
      'admin_id',replace(r.admin_user_id::text,'-',''),'admin_name',coalesce(p.username,'Group admin')
    )),'[]'::jsonb) into v_admin
    from public.era_group_admin_connect_requests r
    join public.organization_members am on am.organization_id=r.group_id and am.user_id=r.admin_user_id and am.role='admin'
    join public.organization_members tm on tm.organization_id=r.group_id and tm.user_id=v_device.owner_id and tm.role='member'
    join public.organizations o on o.id=r.group_id left join public.profiles p on p.id=r.admin_user_id
    where r.device_id=v_device.id and r.status='pending' and r.expires_at>now();
    select coalesce(jsonb_agg(jsonb_build_object('group_id',c.group_id,'group_slug',o.slug,'group_name',o.name)),'[]'::jsonb) into v_consents
    from public.era_group_member_consents c join public.organization_members m on m.organization_id=c.group_id and m.user_id=c.user_id and m.role='member'
    join public.organizations o on o.id=c.group_id where c.user_id=v_device.owner_id;
  end if;
  return jsonb_build_object('group_joins',v_group,'admin_connects',v_admin,'approved_groups',v_consents);
end; $$;

-- Approve/decline a pending admin connection on the target device.
drop function if exists public.respond_device_admin_connect_request(text,text,uuid,boolean);
create function public.respond_device_admin_connect_request(p_connection_code text,p_device_secret text,p_request_id uuid,p_approve boolean)
returns boolean language plpgsql security definer set search_path=public as $$
declare v_device public.devices%rowtype; v_req public.era_group_admin_connect_requests%rowtype;
begin
  select d.* into v_device from public.devices d join public.era_device_secrets s on s.device_id=d.id
  where d.connection_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g')) and s.secret=p_device_secret limit 1;
  if not found then raise exception 'This extension is not registered to this device'; end if;
  select * into v_req from public.era_group_admin_connect_requests where id=p_request_id and device_id=v_device.id and status='pending' and expires_at>now() for update;
  if not found then raise exception 'This admin connection request expired or was already handled'; end if;
  if p_approve then
    if not exists(select 1 from public.organization_members where organization_id=v_req.group_id and user_id=v_req.admin_user_id and role='admin')
       or not exists(select 1 from public.organization_members where organization_id=v_req.group_id and user_id=v_device.owner_id and role='member') then
      raise exception 'Admin role or target membership changed';
    end if;
    -- This path is for an already-consented group only. It must never recreate
    -- consent after the owner revoked it in the extension.
    if not exists(select 1 from public.era_group_member_consents where group_id=v_req.group_id and user_id=v_device.owner_id) then return false; end if;
    update public.era_group_admin_connect_requests set status='approved',reviewed_at=now() where id=v_req.id;
  else
    update public.era_group_admin_connect_requests set status='declined',reviewed_at=now() where id=v_req.id;
  end if;
  return true;
end; $$;

-- Called only after the owner explicitly accepts the first admin connection prompt.
drop function if exists public.approve_device_group_admin_access(text,text,uuid);
create function public.approve_device_group_admin_access(p_connection_code text,p_device_secret text,p_request_id uuid)
returns boolean language plpgsql security definer set search_path=public as $$
declare v_device public.devices%rowtype; v_req public.era_group_admin_connect_requests%rowtype;
begin
  select d.* into v_device from public.devices d join public.era_device_secrets s on s.device_id=d.id
  where d.connection_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g')) and s.secret=p_device_secret limit 1;
  if not found then raise exception 'This extension is not registered to this device'; end if;
  select * into v_req from public.era_group_admin_connect_requests where id=p_request_id and device_id=v_device.id and status='pending' and expires_at>now() for update;
  if not found then raise exception 'This admin connection request expired or was already handled'; end if;
  if not exists(select 1 from public.organization_members where organization_id=v_req.group_id and user_id=v_req.admin_user_id and role='admin')
     or not exists(select 1 from public.organization_members where organization_id=v_req.group_id and user_id=v_device.owner_id and role='member') then
    update public.era_group_admin_connect_requests set status='declined',reviewed_at=now() where id=v_req.id;
    return false;
  end if;
  insert into public.era_group_member_consents(group_id,user_id,consented_at) values(v_req.group_id,v_device.owner_id,now()) on conflict(group_id,user_id) do update set consented_at=now();
  update public.era_group_admin_connect_requests set status='approved',reviewed_at=now() where id=v_req.id;
  return true;
end; $$;

-- The device owner can revoke the group's ongoing admin access from the extension.
drop function if exists public.revoke_device_group_consent(text,text,uuid);
create function public.revoke_device_group_consent(p_connection_code text,p_device_secret text,p_group_id uuid)
returns boolean language plpgsql security definer set search_path=public as $$
declare v_owner uuid;
begin
  select d.owner_id into v_owner from public.devices d join public.era_device_secrets s on s.device_id=d.id
  where d.connection_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g')) and s.secret=p_device_secret limit 1;
  if v_owner is null then raise exception 'This extension is not registered to this device'; end if;
  delete from public.era_group_member_consents where group_id=p_group_id and user_id=v_owner;
  return true;
end; $$;

-- Record successful group-dashboard connections. Only admins can read this history.
create table if not exists public.era_group_connection_history (
  id uuid primary key default gen_random_uuid(),
  group_id uuid not null references public.organizations(id) on delete cascade,
  actor_id uuid not null references auth.users(id) on delete cascade,
  target_user_id uuid not null references auth.users(id) on delete cascade,
  device_id uuid not null references public.devices(id) on delete cascade,
  started_at timestamptz not null default now(),
  ended_at timestamptz,
  connection_mode text not null default 'member' check(connection_mode in ('member','admin'))
);
alter table public.era_group_connection_history add column if not exists connection_mode text not null default 'member' check(connection_mode in ('member','admin'));
alter table public.era_group_connection_history enable row level security;
drop policy if exists "group admins view connection history" on public.era_group_connection_history;
create policy "group admins view connection history" on public.era_group_connection_history
for select to authenticated using(exists(
  select 1 from public.organization_members m where m.organization_id=era_group_connection_history.group_id and m.user_id=auth.uid() and m.role='admin'
));
revoke insert,update,delete on public.era_group_connection_history from anon,authenticated;
grant select on public.era_group_connection_history to authenticated;

drop function if exists public.log_group_connection_start(uuid,uuid);
drop function if exists public.log_group_connection_start(uuid,uuid,text);
create function public.log_group_connection_start(p_group_id uuid,p_device_id uuid,p_mode text default 'member')
returns uuid language plpgsql security definer set search_path=public as $$
declare v_owner uuid; v_actor_role text; v_target_role text; v_id uuid;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if p_mode not in ('member','admin') then raise exception 'Invalid connection mode'; end if;
  select role into v_actor_role from public.organization_members where organization_id=p_group_id and user_id=auth.uid();
  if v_actor_role is null then raise exception 'You are not in this group'; end if;
  select d.owner_id into v_owner from public.devices d join public.organization_devices od on od.device_id=d.id where d.id=p_device_id and od.organization_id=p_group_id;
  if v_owner is null then raise exception 'Device is not in this group'; end if;
  select role into v_target_role from public.organization_members where organization_id=p_group_id and user_id=v_owner;
  if v_target_role is null then raise exception 'Device owner is not in this group'; end if;
  if p_mode='admin' and (v_actor_role<>'admin' or v_target_role<>'member') then raise exception 'Admin connections are allowed only from admins to member devices'; end if;
  insert into public.era_group_connection_history(group_id,actor_id,target_user_id,device_id,connection_mode)
  values(p_group_id,auth.uid(),v_owner,p_device_id,p_mode) returning id into v_id;
  return v_id;
end; $$;

drop function if exists public.finish_group_connection(uuid);
create function public.finish_group_connection(p_history_id uuid)
returns boolean language plpgsql security definer set search_path=public as $$
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  update public.era_group_connection_history set ended_at=now() where id=p_history_id and actor_id=auth.uid() and ended_at is null;
  return found;
end; $$;

-- Existing account and group administration helpers.
drop function if exists public.update_my_username(text);
create function public.update_my_username(p_username text)
returns boolean language plpgsql security definer set search_path=public as $$
declare v_name text;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  v_name=lower(trim(coalesce(p_username,'')));
  if v_name !~ '^[a-z0-9_][a-z0-9_.-]{2,31}$' then raise exception 'Invalid username'; end if;
  if exists(select 1 from public.profiles where lower(username)=v_name and id<>auth.uid()) then raise exception 'That username is already taken'; end if;
  update public.profiles set username=v_name where id=auth.uid();
  if not found then insert into public.profiles(id,username) values(auth.uid(),v_name); end if;
  update auth.users set email=v_name||'@era-login.invalid',email_confirmed_at=coalesce(email_confirmed_at,now()),raw_user_meta_data=jsonb_set(coalesce(raw_user_meta_data,'{}'::jsonb),'{username}',to_jsonb(v_name),true) where id=auth.uid();
  return true;
end; $$;

drop function if exists public.admin_set_member_username(uuid,uuid,text);
create function public.admin_set_member_username(p_org_id uuid,p_user_id uuid,p_username text)
returns boolean language plpgsql security definer set search_path=public as $$
declare v_name text;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if not exists(select 1 from public.organization_members where organization_id=p_org_id and user_id=auth.uid() and role='admin') then raise exception 'Only group admins can rename members'; end if;
  if not exists(select 1 from public.organization_members where organization_id=p_org_id and user_id=p_user_id) then raise exception 'User is not in this group'; end if;
  v_name=lower(trim(coalesce(p_username,'')));
  if v_name !~ '^[a-z0-9_][a-z0-9_.-]{2,31}$' then raise exception 'Invalid username'; end if;
  if exists(select 1 from public.profiles where lower(username)=v_name and id<>p_user_id) then raise exception 'That username is already taken'; end if;
  update public.profiles set username=v_name where id=p_user_id;
  if not found then insert into public.profiles(id,username) values(p_user_id,v_name); end if;
  update auth.users set email=v_name||'@era-login.invalid',email_confirmed_at=coalesce(email_confirmed_at,now()),raw_user_meta_data=jsonb_set(coalesce(raw_user_meta_data,'{}'::jsonb),'{username}',to_jsonb(v_name),true) where id=p_user_id;
  return true;
end; $$;

drop function if exists public.set_organization_member_role(uuid,uuid,text);
create function public.set_organization_member_role(p_org_id uuid,p_user_id uuid,p_role text)
returns boolean language plpgsql security definer set search_path=public as $$
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if p_role not in ('admin','member') then raise exception 'Invalid role'; end if;
  if not exists(select 1 from public.organization_members where organization_id=p_org_id and user_id=auth.uid() and role='admin') then raise exception 'Only group admins can change roles'; end if;
  if p_user_id=auth.uid() and p_role<>'admin' then raise exception 'You cannot remove your own admin role here'; end if;
  if exists(select 1 from public.organization_members where organization_id=p_org_id and user_id=p_user_id and role<>p_role) then
    delete from public.era_group_member_consents where group_id=p_org_id and user_id=p_user_id;
  end if;
  update public.organization_members set role=p_role where organization_id=p_org_id and user_id=p_user_id;
  if not found then raise exception 'Member not found'; end if;
  return true;
end; $$;

drop function if exists public.remove_organization_member(uuid,uuid);
create function public.remove_organization_member(p_org_id uuid,p_user_id uuid)
returns boolean language plpgsql security definer set search_path=public as $$
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if not exists(select 1 from public.organization_members where organization_id=p_org_id and user_id=auth.uid() and role='admin') then raise exception 'Only group admins can remove members'; end if;
  if p_user_id=auth.uid() then raise exception 'You cannot remove yourself. Transfer admin ownership first.'; end if;
  if exists(select 1 from public.organization_members where organization_id=p_org_id and user_id=p_user_id and role='admin') and (select count(*) from public.organization_members where organization_id=p_org_id and role='admin')<=1 then raise exception 'The last group admin cannot be removed'; end if;
  delete from public.organization_devices od using public.devices d where od.device_id=d.id and d.owner_id=p_user_id and od.organization_id=p_org_id;
  update public.devices d set organization_id=(
    select od.organization_id from public.organization_devices od
    where od.device_id=d.id order by od.added_at asc limit 1
  ) where d.owner_id=p_user_id and d.organization_id=p_org_id;
  delete from public.era_group_member_consents where group_id=p_org_id and user_id=p_user_id;
  delete from public.organization_members where organization_id=p_org_id and user_id=p_user_id;
  return true;
end; $$;

drop function if exists public.delete_my_account();
create function public.delete_my_account()
returns boolean language plpgsql security definer set search_path=public,auth as $$
declare v_uid uuid:=auth.uid(); v_group record; v_successor uuid;
begin
  if v_uid is null then raise exception 'Sign in first'; end if;
  -- Reassign owned groups to a remaining member; remove only empty groups.
  for v_group in select id from public.organizations where created_by=v_uid loop
    select user_id into v_successor from public.organization_members
      where organization_id=v_group.id and user_id<>v_uid
      order by case when role='admin' then 0 else 1 end, user_id
      limit 1;
    if v_successor is null then
      delete from public.organizations where id=v_group.id;
    else
      update public.organization_members set role='admin'
        where organization_id=v_group.id and user_id=v_successor;
      update public.organizations set created_by=v_successor where id=v_group.id;
    end if;
  end loop;
  delete from public.organization_members where user_id=v_uid;
  delete from public.devices where owner_id=v_uid;
  delete from auth.users where id=v_uid;
  return true;
end; $$;

-- RLS: group links are readable by slug, but rosters/devices are limited to members.
-- The slug is a public address, not a secret; membership data remains protected.
alter table public.organizations enable row level security;
drop policy if exists "public can resolve group links" on public.organizations;
create policy "public can resolve group links" on public.organizations for select to anon,authenticated using(true);

alter table public.organization_members enable row level security;
drop policy if exists "group members can view group roster" on public.organization_members;
drop function if exists public.era_is_group_member(uuid);
create function public.era_is_group_member(p_group_id uuid)
returns boolean language sql stable security definer set search_path=public as $$
  select exists(select 1 from public.organization_members m where m.organization_id=p_group_id and m.user_id=auth.uid());
$$;
revoke all on function public.era_is_group_member(uuid) from public;
grant execute on function public.era_is_group_member(uuid) to authenticated;
drop policy if exists "group members can view group roster" on public.organization_members;
create policy "group members can view group roster" on public.organization_members for select to authenticated
using(user_id=auth.uid() or public.era_is_group_member(organization_id));
grant select on public.organizations to anon,authenticated;
grant select on public.organization_members to authenticated;
grant select on public.profiles to authenticated;
grant select on public.devices to authenticated;

-- RLS: owners see their devices; group members see only devices in their group;
-- profiles are visible to members who share a group.
alter table public.devices enable row level security;
alter table public.profiles enable row level security;
drop policy if exists "device owners view own devices" on public.devices;
create policy "device owners view own devices" on public.devices for select to authenticated using(owner_id=auth.uid());
drop policy if exists "organization members view organization devices" on public.devices;
create policy "organization members view organization devices" on public.devices for select to authenticated using(
  exists(select 1 from public.organization_devices od join public.organization_members m on m.organization_id=od.organization_id where od.device_id=devices.id and m.user_id=auth.uid())
);
drop policy if exists "organization members view co-member profiles" on public.profiles;
create policy "organization members view co-member profiles" on public.profiles for select to authenticated using(
  id=auth.uid() or exists(select 1 from public.organization_members mine join public.organization_members theirs on theirs.organization_id=mine.organization_id where mine.user_id=auth.uid() and theirs.user_id=profiles.id)
);

-- Function grants. Device-secret RPCs are callable without a user session; the
-- secret is generated per extension install and stored in a table with no client access.
revoke all on function public.register_my_device(text,text,text) from public;
revoke all on function public.era_is_group_member(uuid) from public;
revoke all on function public.register_device_endpoint(text,text,text) from public;
revoke all on function public.create_group(text,text) from public;
revoke all on function public.join_group_by_slug(text,boolean) from public;
revoke all on function public.get_my_group_consent(uuid) from public;
revoke all on function public.attach_my_device_to_group(uuid,text) from public;
revoke all on function public.request_group_member_by_code(uuid,text) from public;
revoke all on function public.respond_device_group_join_request(text,text,uuid,boolean) from public;
revoke all on function public.create_group_admin_connect_request(uuid,uuid,text) from public;
revoke all on function public.poll_device_pending_requests(text,text) from public;
revoke all on function public.respond_device_admin_connect_request(text,text,uuid,boolean) from public;
revoke all on function public.approve_device_group_admin_access(text,text,uuid) from public;
revoke all on function public.revoke_device_group_consent(text,text,uuid) from public;
revoke all on function public.log_group_connection_start(uuid,uuid,text) from public;
revoke all on function public.finish_group_connection(uuid) from public;
revoke all on function public.update_my_username(text) from public;
revoke all on function public.admin_set_member_username(uuid,uuid,text) from public;
revoke all on function public.set_organization_member_role(uuid,uuid,text) from public;
revoke all on function public.remove_organization_member(uuid,uuid) from public;
revoke all on function public.delete_my_account() from public;
grant execute on function public.register_my_device(text,text,text) to authenticated;
grant execute on function public.era_is_group_member(uuid) to authenticated;
grant execute on function public.register_device_endpoint(text,text,text) to anon,authenticated;
grant execute on function public.create_group(text,text) to authenticated;
grant execute on function public.join_group_by_slug(text,boolean) to authenticated;
grant execute on function public.get_my_group_consent(uuid) to authenticated;
grant execute on function public.attach_my_device_to_group(uuid,text) to authenticated;
grant execute on function public.request_group_member_by_code(uuid,text) to authenticated;
grant execute on function public.respond_device_group_join_request(text,text,uuid,boolean) to anon,authenticated;
grant execute on function public.create_group_admin_connect_request(uuid,uuid,text) to authenticated;
grant execute on function public.poll_device_pending_requests(text,text) to anon,authenticated;
grant execute on function public.respond_device_admin_connect_request(text,text,uuid,boolean) to anon,authenticated;
grant execute on function public.approve_device_group_admin_access(text,text,uuid) to anon,authenticated;
grant execute on function public.revoke_device_group_consent(text,text,uuid) to anon,authenticated;
grant execute on function public.log_group_connection_start(uuid,uuid,text) to authenticated;
grant execute on function public.finish_group_connection(uuid) to authenticated;
grant execute on function public.update_my_username(text) to authenticated;
grant execute on function public.admin_set_member_username(uuid,uuid,text) to authenticated;
grant execute on function public.set_organization_member_role(uuid,uuid,text) to authenticated;
grant execute on function public.remove_organization_member(uuid,uuid) to authenticated;
grant execute on function public.delete_my_account() to authenticated;

notify pgrst, 'reload schema';


-- Joining through /group-name requires approval by a group admin.
-- Admin-entered connection-code/link additions retain their existing device approval flow.
create table if not exists public.era_group_slug_join_requests (
  id uuid primary key default gen_random_uuid(),
  group_id uuid not null references public.organizations(id) on delete cascade,
  requested_by uuid not null references auth.users(id) on delete cascade,
  status text not null default 'pending' check(status in ('pending','approved','declined')),
  created_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id) on delete set null
);
create index if not exists era_group_slug_join_requests_group_status_idx
  on public.era_group_slug_join_requests(group_id,status,created_at);
create unique index if not exists era_group_slug_join_requests_one_pending_idx
  on public.era_group_slug_join_requests(group_id,requested_by) where status='pending';
alter table public.era_group_slug_join_requests enable row level security;
drop policy if exists "users and group admins can view slug join requests" on public.era_group_slug_join_requests;
create policy "users and group admins can view slug join requests"
on public.era_group_slug_join_requests for select to authenticated
using (
  requested_by=auth.uid()
  or exists (
    select 1 from public.organization_members m
    where m.organization_id=group_id and m.user_id=auth.uid() and m.role='admin'
  )
);
revoke all on public.era_group_slug_join_requests from anon,authenticated;
grant select on public.era_group_slug_join_requests to authenticated;

create or replace function public.join_group_by_slug(p_slug text,p_approve_admin_access boolean)
returns uuid language plpgsql security definer set search_path=public as $$
declare v_group_id uuid; v_request_id uuid;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if p_approve_admin_access is distinct from true then
    raise exception 'Review and approve the group access notice before requesting to join';
  end if;
  select id into v_group_id from public.organizations where slug=lower(trim(p_slug));
  if v_group_id is null then raise exception 'Group not found'; end if;
  if exists(select 1 from public.organization_members where organization_id=v_group_id and user_id=auth.uid()) then
    raise exception 'You are already a member of this group';
  end if;
  select id into v_request_id from public.era_group_slug_join_requests
    where group_id=v_group_id and requested_by=auth.uid() and status='pending' limit 1;
  if v_request_id is null then
    insert into public.era_group_slug_join_requests(group_id,requested_by)
    values(v_group_id,auth.uid()) returning id into v_request_id;
  end if;
  return v_request_id;
end; $$;

create or replace function public.review_group_slug_join_request(p_request_id uuid,p_approve boolean)
returns boolean language plpgsql security definer set search_path=public as $$
declare v_req public.era_group_slug_join_requests%rowtype;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  select * into v_req from public.era_group_slug_join_requests
    where id=p_request_id and status='pending' for update;
  if not found then raise exception 'This join request is no longer pending'; end if;
  if not exists(
    select 1 from public.organization_members
    where organization_id=v_req.group_id and user_id=auth.uid() and role='admin'
  ) then raise exception 'Only a group admin can review join requests'; end if;
  if p_approve then
    insert into public.organization_members(organization_id,user_id,role)
    values(v_req.group_id,v_req.requested_by,'member')
    on conflict(organization_id,user_id) do nothing;
    insert into public.era_group_member_consents(group_id,user_id,consented_at)
    values(v_req.group_id,v_req.requested_by,now())
    on conflict(group_id,user_id) do update set consented_at=excluded.consented_at;
    insert into public.organization_devices(organization_id,device_id)
     select v_req.group_id,id from public.devices where owner_id=v_req.requested_by
     on conflict do nothing;
     update public.devices set organization_id=coalesce(organization_id,v_req.group_id)
     where owner_id=v_req.requested_by and organization_id is null;
    update public.era_group_slug_join_requests
      set status='approved',reviewed_at=now(),reviewed_by=auth.uid()
      where id=v_req.id;
  else
    update public.era_group_slug_join_requests
      set status='declined',reviewed_at=now(),reviewed_by=auth.uid()
      where id=v_req.id;
  end if;
  return true;
end; $$;

revoke all on function public.join_group_by_slug(text,boolean) from public;
revoke all on function public.review_group_slug_join_request(uuid,boolean) from public;
grant execute on function public.join_group_by_slug(text,boolean) to authenticated;
grant execute on function public.review_group_slug_join_request(uuid,boolean) to authenticated;
notify pgrst, 'reload schema';


-- Admin-generated group join links. The raw code is returned only once;
-- only its SHA-256 hash is stored. Links can be reused until revoked/expired.
create extension if not exists pgcrypto;
create table if not exists public.era_group_join_invites (
  id uuid primary key default gen_random_uuid(),
  group_id uuid not null references public.organizations(id) on delete cascade,
  token_hash text not null unique,
  created_by uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '30 days'),
  revoked_at timestamptz
);
alter table public.era_group_join_invites enable row level security;
revoke all on public.era_group_join_invites from anon,authenticated;

create or replace function public.create_group_join_link(p_group_id uuid)
returns text language plpgsql security definer set search_path=public,extensions as $$
declare v_token text; v_hash text;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if not exists(select 1 from public.organization_members where organization_id=p_group_id and user_id=auth.uid() and role='admin') then
    raise exception 'Only a group admin can create a join link';
  end if;
  v_token := encode(gen_random_bytes(16),'hex');
  v_hash := encode(digest(v_token,'sha256'),'hex');
  insert into public.era_group_join_invites(group_id,token_hash,created_by) values(p_group_id,v_hash,auth.uid());
  return v_token;
end; $$;

create or replace function public.join_group_by_invite_code(p_slug text,p_join_code text,p_approve_admin_access boolean)
returns uuid language plpgsql security definer set search_path=public,extensions as $$
declare v_group_id uuid; v_invite_id uuid;
begin
  if auth.uid() is null then raise exception 'Sign in first'; end if;
  if p_approve_admin_access is distinct from true then raise exception 'Accept the group access notice to continue'; end if;
  if p_join_code is null or length(p_join_code)<16 or length(p_join_code)>128 then raise exception 'Invalid or expired join link'; end if;
  select id into v_group_id from public.organizations where slug=lower(trim(p_slug));
  if v_group_id is null then raise exception 'Group not found'; end if;
  select id into v_invite_id from public.era_group_join_invites
    where group_id=v_group_id and token_hash=encode(digest(p_join_code,'sha256'),'hex')
      and revoked_at is null and expires_at>now() limit 1;
  if v_invite_id is null then raise exception 'This join link is invalid, expired, or revoked'; end if;
  insert into public.organization_members(organization_id,user_id,role)
    values(v_group_id,auth.uid(),'member') on conflict(organization_id,user_id) do nothing;
  insert into public.era_group_member_consents(group_id,user_id,consented_at)
    values(v_group_id,auth.uid(),now()) on conflict(group_id,user_id)
    do update set consented_at=excluded.consented_at;
  insert into public.organization_devices(organization_id,device_id)
    select v_group_id,id from public.devices where owner_id=auth.uid()
    on conflict do nothing;
    update public.devices set organization_id=coalesce(organization_id,v_group_id)
    where owner_id=auth.uid() and organization_id is null;
  return v_group_id;
end; $$;
revoke all on function public.create_group_join_link(uuid) from public;
revoke all on function public.join_group_by_invite_code(text,text,boolean) from public;
grant execute on function public.create_group_join_link(uuid) to authenticated;
grant execute on function public.join_group_by_invite_code(text,text,boolean) to authenticated;
notify pgrst, 'reload schema';


-- Google OAuth profile support.
-- Existing username/password users keep their current usernames. New OAuth users
-- receive a safe, unique-looking ERA username instead of an invalid email local-part.
create or replace function public.era_handle_new_user_profile()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_username text;
begin
  v_username := lower(coalesce(nullif(new.raw_user_meta_data->>'username',''), ''));
  if v_username !~ '^[a-z0-9_][a-z0-9_.-]{2,31}$' then
    v_username := 'google_' || substr(replace(new.id::text, '-', ''), 1, 10);
  end if;

  insert into public.profiles(id, username)
  values(new.id, v_username)
  on conflict (id) do update
    set username = coalesce(public.profiles.username, excluded.username);

  return new;
end;
$$;

-- Admin Spy Connect: separate, opt-in, view-only permission for each group/device.
create table if not exists public.era_group_spy_permissions (
 group_id uuid not null references public.organizations(id) on delete cascade,
 device_id uuid not null references public.devices(id) on delete cascade,
 enabled boolean not null default false, peer_id text, enabled_at timestamptz,
 updated_at timestamptz not null default now(), primary key(group_id,device_id)
);
create table if not exists public.era_group_spy_requests (
 id uuid primary key default gen_random_uuid(), group_id uuid not null references public.organizations(id) on delete cascade,
 device_id uuid not null references public.devices(id) on delete cascade,
 admin_user_id uuid not null references auth.users(id) on delete cascade,
 status text not null default 'pending' check(status in ('pending','approved','declined','expired','revoked')),
 created_at timestamptz not null default now(), expires_at timestamptz not null default(now()+interval '10 minutes'), reviewed_at timestamptz
);
create index if not exists era_group_spy_requests_device_idx on public.era_group_spy_requests(device_id,status,expires_at);
create table if not exists public.era_group_spy_tickets (
 id uuid primary key default gen_random_uuid(), group_id uuid not null, device_id uuid not null, admin_user_id uuid not null,
 token_hash text not null unique, expires_at timestamptz not null default(now()+interval '45 seconds'), used_at timestamptz
);
alter table public.era_group_spy_permissions enable row level security;
alter table public.era_group_spy_requests enable row level security;
alter table public.era_group_spy_tickets enable row level security;
revoke all on public.era_group_spy_permissions,public.era_group_spy_requests,public.era_group_spy_tickets from anon,authenticated;

create or replace function public.create_group_spy_request(p_group_id uuid,p_device_id uuid)
returns uuid language plpgsql security definer set search_path=public as $$
declare v_id uuid; v_owner uuid; v_enabled boolean;
begin
 if auth.uid() is null then raise exception 'Sign in first'; end if;
 if not exists(select 1 from public.organization_members where organization_id=p_group_id and user_id=auth.uid() and role='admin') then raise exception 'Only a group admin can request Admin Spy Connect'; end if;
 select d.owner_id into v_owner from public.devices d join public.organization_devices od on od.device_id=d.id and od.organization_id=p_group_id join public.organization_members m on m.organization_id=p_group_id and m.user_id=d.owner_id and m.role='member' where d.id=p_device_id;
 if v_owner is null then raise exception 'This device is not owned by a member of this group'; end if;
 if not exists(select 1 from public.era_device_secrets where device_id=p_device_id) then raise exception 'This extension is not registered for secure group requests yet'; end if;
 select enabled into v_enabled from public.era_group_spy_permissions where group_id=p_group_id and device_id=p_device_id;
 insert into public.era_group_spy_requests(group_id,device_id,admin_user_id,status,reviewed_at) values(p_group_id,p_device_id,auth.uid(),case when coalesce(v_enabled,false) then 'approved' else 'pending' end,case when coalesce(v_enabled,false) then now() else null end) returning id into v_id;
 return v_id;
end; $$;

create or replace function public.poll_device_spy_requests(p_connection_code text,p_device_secret text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare v_device public.devices%rowtype; v_reqs jsonb;
begin
 select d.* into v_device from public.devices d join public.era_device_secrets s on s.device_id=d.id where d.connection_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g')) and s.secret=p_device_secret limit 1;
 if not found then return '[]'::jsonb; end if;
 update public.era_group_spy_requests set status='expired' where device_id=v_device.id and status='pending' and expires_at<=now();
 update public.era_group_spy_requests r set status='declined',reviewed_at=now() where r.device_id=v_device.id and r.status='pending' and not exists(select 1 from public.organization_members m where m.organization_id=r.group_id and m.user_id=r.admin_user_id and m.role='admin');
 select coalesce(jsonb_agg(jsonb_build_object('request_id',r.id,'group_id',r.group_id,'group_name',o.name,'group_slug',o.slug,'admin_name',coalesce(p.username,'Group admin'))),'[]'::jsonb) into v_reqs
 from public.era_group_spy_requests r join public.organization_members m on m.organization_id=r.group_id and m.user_id=r.admin_user_id and m.role='admin' join public.organizations o on o.id=r.group_id left join public.profiles p on p.id=r.admin_user_id
 where r.device_id=v_device.id and r.status='pending' and r.expires_at>now();
 return v_reqs;
end; $$;

create or replace function public.respond_device_group_spy_request(p_connection_code text,p_device_secret text,p_request_id uuid,p_approve boolean)
returns boolean language plpgsql security definer set search_path=public as $$
declare v_device public.devices%rowtype; v_req public.era_group_spy_requests%rowtype;
begin
 select d.* into v_device from public.devices d join public.era_device_secrets s on s.device_id=d.id where d.connection_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g')) and s.secret=p_device_secret limit 1;
 if not found then raise exception 'This extension is not registered to this device'; end if;
 select * into v_req from public.era_group_spy_requests where id=p_request_id and device_id=v_device.id and status='pending' and expires_at>now() for update;
 if not found then raise exception 'This Spy Connect request expired or was already handled'; end if;
 if not exists(select 1 from public.organization_members where organization_id=v_req.group_id and user_id=v_req.admin_user_id and role='admin') or not exists(select 1 from public.organization_members where organization_id=v_req.group_id and user_id=v_device.owner_id and role='member') then update public.era_group_spy_requests set status='declined',reviewed_at=now() where id=v_req.id; return false; end if;
 if p_approve then
  insert into public.era_group_spy_permissions(group_id,device_id,enabled,enabled_at,updated_at) values(v_req.group_id,v_device.id,true,now(),now()) on conflict(group_id,device_id) do update set enabled=true,enabled_at=now(),updated_at=now();
  update public.era_group_spy_requests set status='approved',reviewed_at=now() where id=v_req.id;
 else update public.era_group_spy_requests set status='declined',reviewed_at=now() where id=v_req.id; end if;
 return true;
end; $$;

create or replace function public.set_device_group_spy_peer(p_connection_code text,p_device_secret text,p_group_id uuid,p_peer_id text)
returns boolean language plpgsql security definer set search_path=public as $$
declare v_device_id uuid;
begin
 select d.id into v_device_id from public.devices d join public.era_device_secrets s on s.device_id=d.id where d.connection_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g')) and s.secret=p_device_secret limit 1;
 if v_device_id is null then raise exception 'This extension is not registered to this device'; end if;
 if p_peer_id !~ '^[A-Za-z0-9_-]{4,100}$' then raise exception 'Invalid PeerJS identity'; end if;
 update public.era_group_spy_permissions set peer_id=p_peer_id,updated_at=now() where group_id=p_group_id and device_id=v_device_id and enabled=true;
 return found;
end; $$;

create or replace function public.revoke_device_group_spy_access(p_connection_code text,p_device_secret text,p_group_id uuid)
returns boolean language plpgsql security definer set search_path=public as $$
declare v_device_id uuid;
begin
 select d.id into v_device_id from public.devices d join public.era_device_secrets s on s.device_id=d.id where d.connection_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g')) and s.secret=p_device_secret limit 1;
 if v_device_id is null then raise exception 'This extension is not registered to this device'; end if;
 update public.era_group_spy_permissions set enabled=false,peer_id=null,updated_at=now() where group_id=p_group_id and device_id=v_device_id;
 update public.era_group_spy_requests set status='revoked',reviewed_at=now() where group_id=p_group_id and device_id=v_device_id and status in ('pending','approved');
 delete from public.era_group_spy_tickets where group_id=p_group_id and device_id=v_device_id;
 return true;
end; $$;

create or replace function public.get_group_spy_request_status(p_request_id uuid)
returns jsonb language plpgsql security definer set search_path=public as $$
declare v_req public.era_group_spy_requests%rowtype; v_peer text;
begin
 if auth.uid() is null then raise exception 'Sign in first'; end if;
 select * into v_req from public.era_group_spy_requests where id=p_request_id;
 if not found then raise exception 'Spy Connect request not found'; end if;
 if not exists(select 1 from public.organization_members where organization_id=v_req.group_id and user_id=auth.uid() and role='admin') then raise exception 'Only a group admin can check this request'; end if;
 select peer_id into v_peer from public.era_group_spy_permissions where group_id=v_req.group_id and device_id=v_req.device_id and enabled=true;
 return jsonb_build_object('status',v_req.status,'peer_id',v_peer);
end; $$;

create or replace function public.create_group_spy_ticket(p_group_id uuid,p_device_id uuid)
returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare v_peer text; v_token text; v_hash text;
begin
 if auth.uid() is null then raise exception 'Sign in first'; end if;
 if not exists(select 1 from public.organization_members where organization_id=p_group_id and user_id=auth.uid() and role='admin') then raise exception 'Only a group admin can start Spy Connect'; end if;
 select sp.peer_id into v_peer from public.era_group_spy_permissions sp join public.organization_devices od on od.device_id=sp.device_id and od.organization_id=sp.group_id join public.devices d on d.id=sp.device_id join public.organization_members m on m.organization_id=sp.group_id and m.user_id=d.owner_id and m.role='member' where sp.group_id=p_group_id and sp.device_id=p_device_id and sp.enabled=true and sp.peer_id is not null;
 if v_peer is null then raise exception 'The device has not enabled Spy Connect or is currently offline'; end if;
 v_token := encode(gen_random_bytes(32),'hex'); v_hash := encode(digest(v_token,'sha256'),'hex');
 insert into public.era_group_spy_tickets(group_id,device_id,admin_user_id,token_hash) values(p_group_id,p_device_id,auth.uid(),v_hash);
 return jsonb_build_object('peer_id',v_peer,'ticket',v_token);
end; $$;

create or replace function public.consume_group_spy_ticket(p_connection_code text,p_device_secret text,p_ticket text)
returns boolean language plpgsql security definer set search_path=public,extensions as $$
declare v_device_id uuid; v_ticket public.era_group_spy_tickets%rowtype;
begin
 select d.id into v_device_id from public.devices d join public.era_device_secrets s on s.device_id=d.id where d.connection_code=upper(regexp_replace(coalesce(p_connection_code,''),'[^A-Za-z0-9]','','g')) and s.secret=p_device_secret limit 1;
 if v_device_id is null then return false; end if;
 select * into v_ticket from public.era_group_spy_tickets where device_id=v_device_id and token_hash=encode(digest(coalesce(p_ticket,''),'sha256'),'hex') and used_at is null and expires_at>now() for update;
 if not found then return false; end if;
 if not exists(select 1 from public.era_group_spy_permissions where group_id=v_ticket.group_id and device_id=v_device_id and enabled=true) or not exists(select 1 from public.organization_members where organization_id=v_ticket.group_id and user_id=v_ticket.admin_user_id and role='admin') or not exists(select 1 from public.organization_members m join public.devices d on d.owner_id=m.user_id where m.organization_id=v_ticket.group_id and m.user_id=(select owner_id from public.devices where id=v_device_id) and m.role='member') then return false; end if;
 update public.era_group_spy_tickets set used_at=now() where id=v_ticket.id;
 return true;
end; $$;

revoke all on function public.create_group_spy_request(uuid,uuid) from public;
revoke all on function public.poll_device_spy_requests(text,text) from public;
revoke all on function public.respond_device_group_spy_request(text,text,uuid,boolean) from public;
revoke all on function public.set_device_group_spy_peer(text,text,uuid,text) from public;
revoke all on function public.revoke_device_group_spy_access(text,text,uuid) from public;
revoke all on function public.get_group_spy_request_status(uuid) from public;
revoke all on function public.create_group_spy_ticket(uuid,uuid) from public;
revoke all on function public.consume_group_spy_ticket(text,text,text) from public;
grant execute on function public.create_group_spy_request(uuid,uuid) to authenticated;
grant execute on function public.poll_device_spy_requests(text,text) to anon,authenticated;
grant execute on function public.respond_device_group_spy_request(text,text,uuid,boolean) to anon,authenticated;
grant execute on function public.set_device_group_spy_peer(text,text,uuid,text) to anon,authenticated;
grant execute on function public.revoke_device_group_spy_access(text,text,uuid) to anon,authenticated;
grant execute on function public.get_group_spy_request_status(uuid) to authenticated;
grant execute on function public.create_group_spy_ticket(uuid,uuid) to authenticated;
grant execute on function public.consume_group_spy_ticket(text,text,text) to anon,authenticated;
notify pgrst, 'reload schema';
