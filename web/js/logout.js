import { byId, returnPath, send, show } from "./common.js";

byId("status").textContent = "Skrái út…";
const response = await send("POST", "/api/logout");
// Ask again instead of trusting the answer: the cookie may still be there.
const ended = response?.ok && (await send("GET", "/api/session"))?.status === 401;
if (ended) {
  const back = returnPath("post_logout_redirect_uri");
  if (back) {
    location.replace(back);
  } else {
    byId("status").textContent = "Útskráning tókst.";
    show("login");
  }
} else {
  // Say so plainly: on a shared computer, a failed log-out must not look like it worked.
  byId("status").textContent = "Útskráning tókst ekki. Innskráning er ennþá virk í þessum vafra.";
  show("retry");
}
