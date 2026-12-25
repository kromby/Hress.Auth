export const byId = (id) => document.getElementById(id);

export const show = (id, visible = true) => {
  byId(id).hidden = !visible;
};

// The Back button can bring a page back exactly as it was left, showing a login that has since ended. Start over instead.
addEventListener("pageshow", (event) => {
  if (event.persisted) {
    location.reload();
  }
});

/** Sends JSON to our own API. Returns null when the server can't be reached. */
export const send = async (method, path, body) => {
  try {
    return await fetch(path, {
      method,
      cache: "no-store",
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    return null;
  }
};

/** Text for a 429: too many wrong passwords. */
export const tooManyAttempts = (response) => {
  const minutes = Math.ceil(Number(response.headers.get("Retry-After")) / 60) || 1;
  return `Of margar tilraunir. Reyndu aftur eftir ${minutes === 1 ? "eina mínútu" : `${minutes} mínútur`}.`;
};

/**
 * Address on our own API that sends the user back to the app, or null when the page was opened without one.
 * The API only follows addresses the app has registered. Pages must never go to an address from the query themselves.
 */
export const returnPath = (uriParameter) => {
  const query = new URLSearchParams(location.search);
  const clientId = query.get("client_id");
  const uri = query.get(uriParameter);
  return clientId && uri ? `/api/return?${new URLSearchParams({ client_id: clientId, return_uri: uri })}` : null;
};
