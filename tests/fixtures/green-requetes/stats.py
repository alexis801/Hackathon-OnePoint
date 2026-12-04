def notes_par_trajet(cursor, trajets):
    notes = {}
    for trajet in trajets:
        cursor.execute("SELECT note FROM avis WHERE trajet_id = %s", (trajet,))
        notes[trajet] = cursor.fetchall()
    return notes
