export function Comentario({ comentario }) {
  return (
    <article>
      <div dangerouslySetInnerHTML={{ __html: comentario.texto }} />
    </article>
  );
}
