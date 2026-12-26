import { byId, send, show, tooManyAttempts } from "./common.js";

// Anyone can link here with any query. It only chooses between these fixed places on our own site,
// and nothing from it is shown. /api/authorize checks the whole request again.
const query = new URLSearchParams(location.search);
const page = ["password", "logout-all"].find((name) => !query.has("response_type") && query.get("next") === name);
const next = query.has("response_type") ? `/api/authorize${location.search}` : page ? `/${page}${location.search}` : null;

// The query comes along, so the user can come back and finish logging in to the app.
byId("forgot").href = `/forgot${location.search}`;

const finish = () => {
  if (next) {
    location.replace(next);
    return;
  }
  show("form", false);
  show("done");
};

const showForm = () => {
  if (page) {
    show(`reason-${page}`);
  }
  show("form");
  byId("username").focus();
};

byId("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.target.querySelector("button");
  const message = byId("message");
  button.disabled = true;
  message.textContent = "";

  const response = await send("POST", "/api/login", {
    username: byId("username").value,
    password: byId("password").value,
  });

  if (response?.ok) {
    // The page may stay open: don't leave the password in the hidden form.
    event.target.reset();
    finish();
    byId("done").focus();
    return;
  }

  button.disabled = false;
  if (response?.status === 401) {
    message.textContent = "Ó nei, það vantar meiri hressleika :( Notendanafn eða lykilorð er ekki rétt!";
    byId("password").value = "";
    byId("password").focus();
  } else if (response?.status === 429) {
    message.textContent = tooManyAttempts(response);
  } else {
    message.textContent = "Innskráning tókst ekki. Reyndu aftur eftir smástund.";
  }
});

// /api/authorize only sends people here without a session, so don't check again: that could loop.
if (query.has("response_type")) {
  showForm();
} else if ((await send("GET", "/api/session"))?.ok) {
  finish();
} else {
  showForm();
}
