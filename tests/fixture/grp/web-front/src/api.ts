import axios from "axios";
export function getUser(id: string) { return axios.get(`/api/users/${id}`); }
