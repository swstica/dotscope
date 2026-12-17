const command = document.querySelector("#install-command");
const button = document.querySelector("#copy-command");
const status = document.querySelector("#copy-status");
const footerArt = document.querySelector(".footer-art");

if (footerArt && "IntersectionObserver" in window) {
  const observer = new IntersectionObserver((entries) => {
    if (entries.some((entry) => entry.intersectionRatio >= 0.25)) {
      footerArt.classList.add("is-scanning");
      observer.unobserve(footerArt);
    }
  }, { threshold: 0.25 });
  observer.observe(footerArt);
}

if (command && button && status) {
  button.hidden = false;
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(command.textContent.trim());
      status.textContent = "Copied. Run it in your project directory.";
    } catch {
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(command);
      selection.removeAllRanges();
      selection.addRange(range);
      command.focus();
      status.textContent = "Copy unavailable. Select the command and copy it manually.";
    }
  });
}
