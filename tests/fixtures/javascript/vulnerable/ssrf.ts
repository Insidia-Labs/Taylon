import axios from "axios";
import fetch from "node-fetch";

export const proxy = (host: string) => fetch(`https://${host}/status`); // expect: js/ssrf
export const avatar = (domain: string) => axios.get("http://" + domain + "/avatar.png"); // expect: js/ssrf
export const typed = (host: string) => fetch(`https://${host}/x` as string); // expect: js/ssrf
