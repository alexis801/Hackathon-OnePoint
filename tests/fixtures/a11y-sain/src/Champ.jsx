export default function Champ({ id, libelle, onChange }) {
  return (
    <>
      <label htmlFor={id}>{libelle}</label>
      <input id={id} onChange={(e) => onChange(e.target.value)} />
      <button onClick={() => onChange("")}>{libelle}</button>
    </>
  );
}
