create table public.pedidos (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users not null,
  total numeric not null
);
