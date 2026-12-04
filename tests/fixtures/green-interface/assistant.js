import OpenAI from "openai";

const client = new OpenAI();

export async function resumer(texte) {
  const reponse = await client.chat.completions.create({
    model: "gpt-4o",
    messages: [{ role: "user", content: texte }],
  });
  return reponse.choices[0].message.content;
}
