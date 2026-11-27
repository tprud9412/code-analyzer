<template>
  <form @submit.prevent="save">
    <input v-model="form.nickname" />
    <div class="bio" v-html="form.bio"></div>
  </form>
</template>

<script setup lang="ts">
import axios from "axios";
const form = { nickname: "", email: "", bio: "" };
async function save() {
  await axios.put("/api/members/me", { nickname: form.nickname, email: form.email });
}
</script>
