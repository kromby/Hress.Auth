import { byId, returnPath, send, show } from "./common.js";

const goToLogin = () => {
  const query = new URLSearchParams(location.search);
  query.set("next", "logout-all");
  query.delete("response_type");
  location.replace(`/login?${query}`);
};

const back = returnPath("return_uri");
if (back) {
  byId("back").querySelector("a").href = back;
  show("back");
}

// Never without the button: a link on another site must not be able to do this.
byId("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.target.querySelector("button");
  byId("message").textContent = "";
  button.disabled = true;

  const response = await send("POST", "/api/logout/all");
  if (response?.ok) {
    show("form", false);
    show("done");
    byId("done").focus();
  } else if (response?.status === 401) {
    goToLogin();
  } else {
    button.disabled = false;
    // Say so plainly: after losing a phone, a failed log-out must not look like it worked.
    byId("message").textContent = "Útskráning tókst ekki. Innskráning er ennþá virk alls staðar. Reyndu aftur eftir smástund.";
  }
});

const session = await send("GET", "/api/session");
if (session?.status === 401) {
  goToLogin();
} else {
  show("form");
}
