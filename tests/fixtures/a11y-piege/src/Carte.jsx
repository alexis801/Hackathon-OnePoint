export default function Carte({ onFermer, titre }) {
  return (
    <div className="carte" onClick={() => onFermer(titre)}>
      <input
        type="email"
        onChange={(e) => maj(e.target.value)}
      />
      <button onClick={onFermer}>{titre}</button>
    </div>
  );
}
