import { byId, send, show, tooManyAttempts } from "./common.js";

// The query came with the user from /login. Going back with it lets them finish logging in to the app.
byId("back").querySelector("a").href = `/login${location.search}`;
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
    client_id: new URLSearchParams(location.search).get("client_id"),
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
