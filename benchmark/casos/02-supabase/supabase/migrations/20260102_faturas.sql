create table public.faturas (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users not null,
  total numeric not null
);
alter table public.faturas enable row level security;
create policy "dono le as proprias faturas" on public.faturas
  for select using (auth.uid() = user_id);
