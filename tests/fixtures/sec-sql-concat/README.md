# Fixture sec-sql-concat

Le texte d'un fichier `.md` n'est jamais examiné :

```js
db.query("SELECT * FROM users WHERE id = " + req.params.id);
```
