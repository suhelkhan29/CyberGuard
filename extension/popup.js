const BACKEND_URL = "http://127.0.0.1:8000/api/analyze/url";

function setStatus(text) {
  document.getElementById("status").textContent = text;
}

function showResult(data) {
  document.getElementById("status").textContent = "";
  document.getElementById("result").classList.remove("hidden");

  const verdict = document.getElementById("verdict");
  verdict.textContent = data.verdict;
  verdict.className = "verdict " + data.verdict.toLowerCase();

  document.getElementById("score").textContent = `Risk score: ${data.score} / 100`;

  const list = document.getElementById("reasons");
  list.innerHTML = "";
  for (const reason of data.reasons) {
    const item = document.createElement("li");
    item.textContent = reason;  // textContent, so page text is never run as HTML
    list.appendChild(item);
  }
}

async function main() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const url = tab && tab.url;

  if (!url || !/^https?:\/\//.test(url)) {
    setStatus("This page cannot be checked. CyberGuard only checks http and https websites.");
    return;
  }

  document.getElementById("site").textContent = url;
  setStatus("Checking this site...");

  try {
    const response = await fetch(BACKEND_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: url }),
    });
    if (!response.ok) {
      setStatus(`The CyberGuard backend returned an error (HTTP ${response.status}).`);
      return;
    }
    showResult(await response.json());
  } catch (error) {
    setStatus("Could not reach the CyberGuard backend. Is uvicorn running on 127.0.0.1:8000?");
  }
}

main();