function checkURL(input) {
    const reasons = [];
    let score = 100;

    // Check for basic URL structure
    if (!input.match(/^(http|https):\/\//i)) {
        reasons.push("Missing HTTP/HTTPS protocol");
        score -= 20;
    }

    // Check for suspicious TLD
    const suspiciousTLDs = ['.xyz', '.tk', '.ml', '.ga', '.cf'];
    if (suspiciousTLDs.some(tld => input.toLowerCase().endsWith(tld))) {
        reasons.push("Suspicious top-level domain");
        score -= 30;
    }

    // Check for IP address instead of domain
    if (input.match(/^https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/)) {
        reasons.push("IP address used instead of domain name");
        score -= 25;
    }

    // Check for excessive subdomains
    const subdomainCount = (input.match(/\./g) || []).length;
    if (subdomainCount > 3) {
        reasons.push("Excessive number of subdomains");
        score -= 15;
    }

    // Check for common misspellings of popular domains
    const commonMisspellings = ['googel', 'faecbook', 'paypaI', 'amaz0n'];
    if (commonMisspellings.some(word => input.toLowerCase().includes(word))) {
        reasons.push("Contains common misspelling of popular domain");
        score -= 40;
    }

    // Check for suspicious characters
    if (input.match(/[^a-zA-Z0-9-._~:/?#\[\]@!$&'()*+,;=]/)) {
        reasons.push("Contains suspicious characters");
        score -= 20;
    }

    return {
        safe: score > 70,
        score: Math.max(0, score),
        reasons: reasons.length ? reasons : ["No suspicious patterns detected"]
    };
}

function displayResult(result) {
    const resultElement = document.getElementById('result');
    if (!resultElement) return;

    const checkIcon = `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`;
    
    const xIcon = `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`;
    
    const shieldAlertIcon = `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>`;

    const scoreClass = result.score > 70 ? 'safe' : result.score > 40 ? 'warning' : 'danger';

    resultElement.innerHTML = `
        <div class="result-card">
            <div class="result-header">
                <div class="status-group">
                    <div class="icon-circle ${result.safe ? 'success' : 'danger'}">
                        ${result.safe ? checkIcon : shieldAlertIcon}
                    </div>
                    <h2>${result.safe ? 'URL appears safe' : 'Potentially dangerous URL'}</h2>
                </div>
                <div class="score">
                    <span class="score-label">Safety Score:</span>
                    <span class="score-value ${scoreClass}">${result.score}%</span>
                </div>
            </div>

            <div class="analysis">
                <h3 class="analysis-title">Analysis Results:</h3>
                <ul class="reasons-list">
                    ${result.reasons.map(reason => `
                        <li class="reason-item">
                            <span class="reason-icon ${result.safe ? 'success' : 'danger'}">
                                ${result.safe ? checkIcon : xIcon}
                            </span>
                            ${reason}
                        </li>
                    `).join('')}
                </ul>
            </div>
        </div>
    `;
}

/*document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('urlForm');
    const input = document.getElementById('urlInput');

    form.addEventListener('submit', (e) => {
        e.preventDefault();
        const result = checkURL(input.value);
        displayResult(result);
    });
});*/
document.getElementById("urlForm").addEventListener("submit", function(event) {
    event.preventDefault();
    let urlInput = document.getElementById("urlInput").value;
    
    fetch("http://192.168.220.182:5000/check", { 
        // Change IP if needed
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify({ url: urlInput })
    })
    .then(response => response.json())
    .then(data => {
        let resultDiv = document.getElementById("result");
        resultDiv.innerHTML = `<p>Score: ${data.score}</p><p>Safe: ${data.safe}</p><p>Reasons: ${data.reasons.join(", ")}</p>`;
    })
    .catch(error => console.error("Error:", error));
});
