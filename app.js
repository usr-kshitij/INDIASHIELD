function scan() {
  const input = document.getElementById("inputBox").value.trim();
  if (!input) return alert("Enter something first");

  toggleLoader(true);

  setTimeout(() => {
    const result = analyzeInput(input);
    toggleLoader(false);
    displayResult(result);
  }, 1000);
}

// ================= CORE ENGINE =================

function analyzeInput(input) {
  const signals = [];
  let riskScore = 0;

  const context = detectContext(input);

  // ---- GOV DOMAIN WHITELIST (VERY IMPORTANT) ----
  if (context === "url") {
    const domain = extractDomain(input);
    if (domain && isTrustedGovDomain(domain)) {
      signals.push(createSignal(
        "Official government domain detected",
        -30,
        "trusted"
      ));
    }
  }

  if (context === "url") applyURLSignals(input, signals);
  if (context === "message") applyMessageSignals(input, signals);
    applyJobScamSignals(input, signals);

  if (context === "upi") applyUPISignals(input, signals);

  const brandSignal = detectBrandImpersonation(input);
  if (brandSignal) signals.push(brandSignal);

  if (/[^\x00-\x7F]/.test(input)) {
    signals.push(createSignal(
      "Unicode or look-alike character usage detected",
      25,
      "high"
    ));
  }

  // SAFE fallback
  if (signals.length === 0) {
    signals.push(createSignal(
      "No suspicious patterns detected",
      0,
      "low"
    ));
  }

  // ---- SCORE ----
  signals.forEach(s => riskScore += s.weight);
  riskScore = Math.max(0, Math.min(100, Math.round(riskScore * scoreDamping(signals))));

  // ---- CONFIDENCE ----
  let confidence = calculateConfidence(signals);

  // SAFE confidence boost
  if (riskScore === 0 || signals.every(s => s.severity === "low" || s.severity === "trusted")) {
    confidence = Math.max(confidence, 75);
  }

  return { score: riskScore, confidence, signals };
}

// ================= CONTEXT =================

function detectContext(input) {
  if (/https?:\/\//i.test(input)) return "url";
  if (/@/.test(input)) return "upi";
  return "message";
}

// ================= SIGNAL MODEL =================

function createSignal(reason, weight, severity) {
  return { reason, weight, severity };
}

// ================= URL RULES =================

function applyURLSignals(input, signals) {
  const domain = extractDomain(input);
  if (!domain) return;

  if (/bit\.ly|tinyurl|t\.co|goo\.gl/i.test(input)) {
    signals.push(createSignal("Shortened URL detected", 20, "medium"));
  }

  if (/https?:\/\/\d+\.\d+\.\d+\.\d+/.test(input)) {
    signals.push(createSignal("IP-based URL used", 30, "high"));
  }

  if (/^[a-z0-9]{6,}\./i.test(domain)) {
    signals.push(createSignal("Random or high-entropy subdomain", 15, "medium"));
  }

  const freeHost = detectFreeHostingAbuse(domain);
  if (freeHost) {
    signals.push(createSignal(freeHost, 35, "critical"));
  }

  const brandMismatch = detectBrandDomainMismatch(input, domain);
  if (brandMismatch) {
    signals.push(createSignal(brandMismatch, 40, "critical"));
  }
}

// ================= MESSAGE RULES (CORRELATED) =================

function applyMessageSignals(input, signals) {
  const text = input.toLowerCase();

  const urgency = /urgent|immediately|submit|verify|blocked|limited|act now/.test(text);
  const authority = /income tax|tax department|gov|government|bank|upi|support team/.test(text);
  const refund = /refund pending|tax refund|refund available|claim refund/.test(text);

  if (urgency) {
    signals.push(createSignal(
      "Urgency or forced-action language detected",
      25,
      "high"
    ));
  }

  if (authority) {
    signals.push(createSignal(
      "Impersonation of government or trusted authority",
      35,
      "critical"
    ));
  }

  if (refund) {
    signals.push(createSignal(
      "Refund-based scam pattern detected",
      30,
      "critical"
    ));
  }

  // Correlation lock (cannot bypass)
  if (urgency && authority && refund) {
    signals.push(createSignal(
      "High-confidence government refund scam pattern",
      40,
      "critical"
    ));
  }
}

// ================= UPI RULES =================

function applyUPISignals(input, signals) {
  if (/reward|refund|cash|help|support/i.test(input)) {
    signals.push(createSignal(
      "Lure-based or misleading UPI handle",
      35,
      "critical"
    ));
  }

  if (/^[a-z0-9]{10,}@/i.test(input)) {
    signals.push(createSignal(
      "Randomized or suspicious UPI identifier",
      20,
      "medium"
    ));
  }
}

// ================= HELPERS =================

function extractDomain(text) {
  try {
    return new URL(text).hostname;
  } catch {
    return null;
  }
}

function isTrustedGovDomain(domain) {
  return domain.endsWith(".gov.in") || domain.endsWith(".nic.in");
}

function detectBrandImpersonation(text) {
  const patterns = [
    [/rnicrosoft|micros0ft/i, "Microsoft"],
    [/paypaI/i, "PayPal"],
    [/g00gle/i, "Google"],
    [/faceb00k/i, "Facebook"],
    [/instagrarn/i, "Instagram"],
    [/arnazon/i, "Amazon"]
  ];

  for (let [regex, brand] of patterns) {
    if (regex.test(text)) {
      return createSignal(
        `Brand impersonation using look-alike text (${brand})`,
        45,
        "critical"
      );
    }
  }
  return null;
}

function detectBrandDomainMismatch(text, domain) {
  const brands = ["paypal", "google", "amazon", "facebook", "instagram", "microsoft", "sbi"];
  for (let brand of brands) {
    if (text.toLowerCase().includes(brand) && !domain.includes(brand)) {
      return `Mentions ${brand} but domain does not match official source`;
    }
  }
  return null;
}

function detectFreeHostingAbuse(domain) {
  const hosts = [
    "wixsite.com", "sites.google.com", "github.io",
    "netlify.app", "vercel.app", "firebaseapp.com", "web.app"
  ];
  return hosts.find(h => domain.endsWith(h))
    ? "Hosted on free platform commonly abused for phishing"
    : null;
}

// ================= RISK LOGIC =================

function scoreDamping(signals) {
  const critical = signals.filter(s => s.severity === "critical").length;
  if (critical >= 2) return 1;
  if (signals.length <= 2) return 0.8;
  return 0.9;
}

function calculateConfidence(signals) {
  const severities = new Set(signals.map(s => s.severity));
  return Math.min(95, 40 + severities.size * 20);
}

// ================= UI =================

function toggleLoader(state) {
  document.getElementById("loader").classList.toggle("hidden", !state);
  document.getElementById("result").classList.add("hidden");
}

function displayResult({ score, confidence, signals }) {
  const status =
    score > 60 ? "HIGH RISK" :
    score > 30 ? "SUSPICIOUS" : "SAFE";

  const color =
    status === "HIGH RISK" ? "#ef4444" :
    status === "SUSPICIOUS" ? "#facc15" : "#22c55e";

  document.getElementById("status").innerText = status;
  document.getElementById("status").style.color = color;
  document.getElementById("score").innerText =
    `Risk Score: ${score}/100 | Confidence: ${confidence}%`;

  const ul = document.getElementById("reasons");
  ul.innerHTML = "";

  signals.forEach(s => {
    const li = document.createElement("li");
    li.innerText = s.reason;
    ul.appendChild(li);
  });

  document.getElementById("result").classList.remove("hidden");
}

function applyJobScamSignals(input, signals) {
  const text = input.toLowerCase();

  let jobSignals = 0;

  if (/work from home|part time job|earn from home/i.test(text)) jobSignals++;
  if (/no fees|no investment/i.test(text)) jobSignals++;
  if (/salary|earn|income/i.test(text) && /\d{4,}/.test(text)) jobSignals++;
  if (/hr recruiter|hiring|vacancy/i.test(text)) jobSignals++;
  if (/@gmail\.com/.test(text)) jobSignals++;

  if (jobSignals >= 3) {
    signals.push(createSignal(
      "Fake job recruitment scam pattern detected",
      45,
      "critical"
    ));
  }
}
