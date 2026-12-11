-- Esquema inicial do app de exemplo

create table public.perfis (
  id uuid primary key references auth.users (id),
  nome text,
  email text,
  cpf text,
  telefone text,
  papel text default 'cliente'
);

create table public.produtos (
  id bigint generated always as identity primary key,
  nome text not null,
  descricao text,
  preco numeric(10, 2) not null,
  estoque integer default 0
);

alter table public.produtos enable row level security;

create policy "produtos visiveis a todos"
  on public.produtos for select
  using (true);

create table public.pedidos (
  id bigint generated always as identity primary key,
  cliente_id uuid references public.perfis (id),
  total numeric(10, 2),
  endereco text,
  status text default 'novo',
  criado_em timestamptz default now()
);

alter table public.pedidos disable row level security;

create table public.cupons (
  codigo text primary key,
  desconto numeric(5, 2) not null,
  usos integer default 0
);

alter table public.cupons enable row level security;

create policy "cupons liberados"
  on public.cupons for all
  using (true)
  with check (true);

insert into storage.buckets (id, name, public)
values ('comprovantes', 'comprovantes', true);
