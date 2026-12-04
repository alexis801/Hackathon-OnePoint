import DOMPurify from "dompurify";

export function Bio({ profil }) {
  return (
    <section>
      <div dangerouslySetInnerHTML={{ __html: profil.bio }} />
      <div dangerouslySetInnerHTML={{ __html: "<br/>" }} />
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(profil.bio) }} />
      <p>{profil.nom}</p>
    </section>
  );
}
