document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("feedbackForm");
    const statusEl = document.getElementById("feedbackStatus");
    const submitBtn = document.getElementById("feedbackSubmitBtn");

    if (!form) return;

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        submitBtn.disabled = true;
        submitBtn.textContent = "Submitting...";
        statusEl.textContent = "";
        statusEl.classList.remove("status-error");

        try {
            const res = await fetch("/api/feedback", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    securityFeeling: Number(document.getElementById("securityFeeling").value),
                    satisfaction: Number(document.getElementById("satisfaction").value),
                    easeOfUse: Number(document.getElementById("easeOfUse").value),
                    requestedFeatures: document.getElementById("requestedFeatures").value,
                    securityConcerns: document.getElementById("securityConcerns").value,
                    suggestions: document.getElementById("suggestions").value
                })
            });

            const data = await res.json();
            if (!res.ok) {
                throw new Error(data.message || "Failed to submit feedback.");
            }

            statusEl.textContent = data.message || "Thank you for your feedback!";
            form.reset();
        } catch (err) {
            statusEl.textContent = err.message;
            statusEl.classList.add("status-error");
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = "Submit Feedback";
        }
    });
});
