<template>
  <article>
    <div v-html="message.contenu"></div>
    <div v-html="'<em>fixe</em>'"></div>
    <p>{{ message.auteur }}</p>
    <p v-text="message.auteur"></p>
  </article>
</template>

<script>
export default { props: ["message"] };
</script>
