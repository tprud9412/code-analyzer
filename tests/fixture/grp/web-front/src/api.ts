import axios from "axios";
export function getUser(id: string) { return axios.get(`/api/users/${id}`); }
export function updateMe(nickname: string, email: string) {
  return axios.put("/api/members/me", { nickname, email });
}
export function updateProfile(nickname: string, bio: string) {
  return axios.put("/api/members/me/profile", { nickname: nickname, bio });
}
