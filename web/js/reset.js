import { byId, returnPath, send, show } from "./common.js";

// After "#", so the code never reaches a server log. Opening the page doesn't use it up: mail scanners open links too.
const code = location.hash.slice(1);

// The app starts a new login itself. The one the user began is in another tab and can't continue here.
const back = returnPath("return_uri");
if (back) {
  byId("continue").href = back;
  byId("again").href = `/forgot${location.search}`;
}

// The code has no more use. Take it out of the address, so Reload and Back don't show the form again.
const dropCode = () => history.replaceState(null, "", location.pathname + location.search);

const showOnly = (id) => {
  show("form", false);
  show(id);
  byId(id).focus();
};

// A newer link opened in the same tab only changes what comes after "#", which doesn't load the page again.
addEventListener("hashchange", () => location.reload());

byId("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.target.querySelector("button");
  const message = byId("message");
  const newPassword = byId("newPassword").value;
  message.textContent = "";

  if (newPassword !== byId("confirmPassword").value) {
    message.textContent = "Lykilorðin eru ekki eins.";
    byId("confirmPassword").focus();
    return;
  }

  button.disabled = true;
  const response = await send("POST", "/api/password/reset", { code, newPassword });
  if (response?.ok) {
    dropCode();
    event.target.reset();
    showOnly("done");
    return;
  }

  if (response?.status === 400) {
    const error = await response.json().catch(() => null);
    if (error?.error === "invalid_code") {
      dropCode();
      event.target.reset();
      showOnly("invalid");
      return;
    }
    message.textContent = "Nýja lykilorðið þarf að vera að minnsta kosti 8 stafir og má ekki vera bara bil.";
  } else {
    message.textContent = "Ekki tókst að vista lykilorðið. Reyndu aftur eftir smástund.";
  }
  button.disabled = false;
});

if (code) {
  show("form");
  byId("newPassword").focus();
} else {
  showOnly("invalid");
}
