/* =========================================================
   KVaultX Landing Page Interactions
   ========================================================= */

document.addEventListener("DOMContentLoaded", () => {
    // 1. Mobile Navigation Toggle
    const header = document.querySelector(".site-header");
    const menuBtn = document.getElementById("mobileMenuBtn");

    if (menuBtn && header) {
        menuBtn.addEventListener("click", () => {
            const isOpen = header.classList.toggle("menu-open");
            menuBtn.setAttribute("aria-expanded", String(isOpen));
        });

        header.querySelectorAll("a").forEach((link) => {
            link.addEventListener("click", () => {
                header.classList.remove("menu-open");
                menuBtn.setAttribute("aria-expanded", "false");
            });
        });
    }

    // 2. FAQ Accordion
    const faqItems = document.querySelectorAll(".faq-item");
    faqItems.forEach((item) => {
        const trigger = item.querySelector(".faq-trigger");
        const panel = item.querySelector(".faq-panel");
        if (!trigger || !panel) return;

        trigger.addEventListener("click", () => {
            const isOpen = item.classList.contains("open");

            // Close others for clean UX
            faqItems.forEach((other) => {
                if (other !== item) {
                    other.classList.remove("open");
                    const otherTrigger = other.querySelector(".faq-trigger");
                    const otherPanel = other.querySelector(".faq-panel");
                    if (otherTrigger) otherTrigger.setAttribute("aria-expanded", "false");
                    if (otherPanel) otherPanel.style.maxHeight = null;
                }
            });

            if (isOpen) {
                item.classList.remove("open");
                trigger.setAttribute("aria-expanded", "false");
                panel.style.maxHeight = null;
            } else {
                item.classList.add("open");
                trigger.setAttribute("aria-expanded", "true");
                panel.style.maxHeight = `${panel.scrollHeight}px`;
            }
        });
    });

    // 3. Subtle Scroll Reveal
    const revealEls = document.querySelectorAll(".reveal");
    if ("IntersectionObserver" in window) {
        const observer = new IntersectionObserver(
            (entries) => {
                entries.forEach((entry) => {
                    if (entry.isIntersecting) {
                        entry.target.classList.add("visible");
                        observer.unobserve(entry.target);
                    }
                });
            },
            { threshold: 0.12 }
        );
        revealEls.forEach((el) => observer.observe(el));
    } else {
        revealEls.forEach((el) => el.classList.add("visible"));
    }
});
