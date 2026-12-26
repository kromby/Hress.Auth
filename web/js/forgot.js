import { byId, returnPath, send, show, tooManyAttempts } from "./common.js";

// From /login, the query lets the user go back and finish logging in to the app.
// From a link that didn't work there is no login to finish, so go to the app, which starts a new one.
const query = new URLSearchParams(location.search);
const canFinishLogin = query.has("response_type") || ["password", "logout-all"].includes(query.get("next"));
byId("back").querySelector("a").href = (!canFinishLogin && returnPath("return_uri")) || `/login${location.search}`;
show("back");
show("form");
byId("user").focus();

byId("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.target.querySelector("button");
  const message = byId("message");
  button.disabled = true;
  message.textContent = "";

  const response = await send("POST", "/api/password/forgot", {
    user: byId("user").value,
    client_id: query.get("client_id"),
  });

  if (response?.ok) {
    show("form", false);
    show("done");
    byId("done").focus();
    return;
  }

  button.disabled = false;
  message.textContent =
    response?.status === 429 ? tooManyAttempts(response) : "Ekki tókst að senda hlekk. Reyndu aftur eftir smástund.";
});
