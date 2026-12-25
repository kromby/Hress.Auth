import { byId, returnPath, send, show, tooManyAttempts } from "./common.js";

const goToLogin = () => {
  const query = new URLSearchParams(location.search);
  query.set("next", "password");
  query.delete("response_type");
  location.replace(`/login?${query}`);
};

const back = returnPath("return_uri");
if (back) {
  byId("back").querySelector("a").href = back;
  show("back");
}

byId("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.target.querySelector("button");
  const message = byId("message");
  const newPassword = byId("newPassword").value;
  message.textContent = "";

  if (newPassword !== byId("confirmPassword").value) {
    message.textContent = "Nýju lykilorðin eru ekki eins.";
    byId("confirmPassword").focus();
    return;
  }

  button.disabled = true;
  const response = await send("PUT", "/api/password", { password: byId("password").value, newPassword });
  if (response?.ok) {
    event.target.reset();
    show("form", false);
    show("done");
    byId("done").focus();
    return;
  }

  if (response?.status === 401) {
    // A wrong password has an error code in the body. Without one, the session has ended.
    const error = await response.json().catch(() => null);
    if (error?.error !== "wrong_password") {
      goToLogin();
      return;
    }
    button.disabled = false;
    message.textContent = "Núverandi lykilorð er ekki rétt.";
    byId("password").value = "";
    byId("password").focus();
    return;
  }

  button.disabled = false;
  if (response?.status === 400) {
    message.textContent = "Nýja lykilorðið þarf að vera að minnsta kosti 8 stafir og má ekki vera bara bil.";
  } else if (response?.status === 429) {
    message.textContent = tooManyAttempts(response);
  } else {
    message.textContent = "Ekki tókst að breyta lykilorðinu. Reyndu aftur eftir smástund.";
  }
});

const session = await send("GET", "/api/session");
if (session?.status === 401) {
  goToLogin();
} else {
  show("form");
  byId("password").focus();
}
