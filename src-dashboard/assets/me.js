// Copy buttons for folder addresses. They stay hidden without JavaScript, and
// the addresses remain selectable text.
document.querySelectorAll("[data-copy]").forEach((button) => {
  const code = button.parentElement.querySelector("code");
  button.hidden = false;
  button.addEventListener("click", async () => {
    let label = "Copied";
    try {
      await navigator.clipboard.writeText(code.textContent);
    } catch {
      getSelection().selectAllChildren(code);
      label = "Press Ctrl or ⌘ C";
    }
    button.textContent = label;
    setTimeout(() => { button.textContent = "Copy"; }, 2000);
  });
});
