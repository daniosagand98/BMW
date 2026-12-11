-- Karta remontu BMW E90: schemat bazy (Supabase / Postgres).
-- Tabele leżą w schemacie "bmw", którego API nie udostępnia.
-- Strona łączy się tylko przez funkcje bmw_*, które sprawdzają PIN w bazie.
-- PIN-y i dane z cenami NIE są w tym repozytorium.
create schema if not exists bmw;
revoke all on schema bmw from public, anon, authenticated;

create table if not exists bmw.parts(id text primary key, data jsonb not null default '{}'::jsonb, updated_at timestamptz not null default now());
create table if not exists bmw.priv(id text primary key, data jsonb not null default '{}'::jsonb, updated_at timestamptz not null default now());
create table if not exists bmw.config(k text primary key, v jsonb not null);
create table if not exists bmw.fails(ip text not null, at timestamptz not null default now());
create index if not exists fails_ip_at on bmw.fails(ip, at);
alter table bmw.parts enable row level security;
alter table bmw.priv enable row level security;
alter table bmw.config enable row level security;
alter table bmw.fails enable row level security;
revoke all on all tables in schema bmw from public, anon, authenticated;

-- rola z PIN-u; 8 błędnych PIN-ów z jednego adresu w 15 min blokuje go na 15 min
create or replace function bmw.role_of(p_pin text) returns text
language plpgsql security definer set search_path = '' as $$
declare v_ip text; v_n int; v_o text; v_m text;
begin
  v_ip := coalesce(split_part(current_setting('request.headers', true)::json->>'x-forwarded-for', ',', 1), 'unknown');
  select count(*) into v_n from bmw.fails where ip = v_ip and at > now() - interval '15 minutes';
  if v_n >= 8 then raise exception 'Za dużo błędnych PIN-ów. Spróbuj za 15 minut.'; end if;
  select v->>'pinO', v->>'pinM' into v_o, v_m from bmw.config where k = 'main';
  if p_pin is not null and v_o is not null and extensions.crypt(p_pin, v_o) = v_o then return 'owner'; end if;
  if p_pin is not null and v_m is not null and extensions.crypt(p_pin, v_m) = v_m then return 'mech'; end if;
  insert into bmw.fails(ip) values (v_ip);
  delete from bmw.fails where at < now() - interval '1 day';
  return null;
end $$;
revoke all on function bmw.role_of(text) from public, anon, authenticated;

create or replace function public.bmw_get(p_pin text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r text; res jsonb;
begin
  r := bmw.role_of(p_pin);
  if r is null then return jsonb_build_object('role', null); end if;
  res := jsonb_build_object('role', r,
    'cfg', (select jsonb_build_object('km', v->'km', 'kmAt', v->'kmAt') from bmw.config where k='main'),
    'parts', coalesce((select jsonb_object_agg(id, data) from bmw.parts), '{}'::jsonb));
  if r = 'owner' then res := res || jsonb_build_object('priv', coalesce((select jsonb_object_agg(id, data) from bmw.priv), '{}'::jsonb)); end if;
  return res;
end $$;

create or replace function public.bmw_save_part(p_pin text, p_id text, p_data jsonb) returns boolean
language plpgsql security definer set search_path = '' as $$
declare r text; allowed text[] := array['status','partNo','km','when','doneBy','mechPrice','note','mechNote','upd'];
  d jsonb := '{}'::jsonb; k text;
begin
  r := bmw.role_of(p_pin);
  if r is null then raise exception 'Zły PIN'; end if;
  if p_id !~ '^[a-z0-9]{2,20}$' then raise exception 'Złe id'; end if;
  if r = 'owner' then d := p_data;
  else
    if p_data ? 'status' and not (p_data->>'status' = any(array['Zrobione','Sprawdzone','Do sprawdzenia','Do zrobienia','Części do zamówienia'])) then
      raise exception 'Niedozwolony status';
    end if;
    for k in select jsonb_object_keys(p_data) loop
      if k = any(allowed) then d := d || jsonb_build_object(k, p_data->k); end if;
    end loop;
    if not exists(select 1 from bmw.parts where id = p_id) then
      d := d || jsonb_build_object('name', left(coalesce(p_data->>'name','Pozycja'),200), 'cat', 'Inne', 'order', coalesce((p_data->>'order')::numeric, 999), 'by', 'mech');
    end if;
  end if;
  insert into bmw.parts(id, data) values (p_id, d)
  on conflict (id) do update set data = bmw.parts.data || excluded.data, updated_at = now();
  return true;
end $$;

create or replace function public.bmw_save_priv(p_pin text, p_id text, p_data jsonb) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  if bmw.role_of(p_pin) is distinct from 'owner' then raise exception 'Brak dostępu'; end if;
  insert into bmw.priv(id, data) values (p_id, p_data)
  on conflict (id) do update set data = excluded.data, updated_at = now();
  return true;
end $$;

create or replace function public.bmw_delete(p_pin text, p_id text) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  if bmw.role_of(p_pin) is distinct from 'owner' then raise exception 'Brak dostępu'; end if;
  delete from bmw.parts where id = p_id; delete from bmw.priv where id = p_id;
  return true;
end $$;

create or replace function public.bmw_set_km(p_pin text, p_km text) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  if bmw.role_of(p_pin) is distinct from 'owner' then raise exception 'Brak dostępu'; end if;
  if p_km !~ '^\d{3,7}$' then raise exception 'Zły przebieg'; end if;
  update bmw.config set v = v || jsonb_build_object('km', p_km, 'kmAt', to_char(now() at time zone 'Europe/Warsaw','DD.MM.YYYY')) where k='main';
  return true;
end $$;

create or replace function public.bmw_set_pins(p_pin text, p_owner text, p_mech text) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  if bmw.role_of(p_pin) is distinct from 'owner' then raise exception 'Brak dostępu'; end if;
  if p_owner is not null and p_owner !~ '^\d{4}$' then raise exception 'PIN musi mieć 4 cyfry'; end if;
  if p_mech is not null and p_mech !~ '^\d{4}$' then raise exception 'PIN musi mieć 4 cyfry'; end if;
  if p_owner is not null then update bmw.config set v = v || jsonb_build_object('pinO', extensions.crypt(p_owner, extensions.gen_salt('bf'))) where k='main'; end if;
  if p_mech is not null then update bmw.config set v = v || jsonb_build_object('pinM', extensions.crypt(p_mech, extensions.gen_salt('bf'))) where k='main'; end if;
  return true;
end $$;

revoke all on function public.bmw_get(text), public.bmw_save_part(text,text,jsonb), public.bmw_save_priv(text,text,jsonb), public.bmw_delete(text,text), public.bmw_set_km(text,text), public.bmw_set_pins(text,text,text) from public;
grant execute on function public.bmw_get(text), public.bmw_save_part(text,text,jsonb), public.bmw_save_priv(text,text,jsonb), public.bmw_delete(text,text), public.bmw_set_km(text,text), public.bmw_set_pins(text,text,text) to anon, authenticated;
