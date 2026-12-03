/**
 * PDF MALWARE SCANNER - HISTORY INTERACTION MODULE
 * Search filtering, expandable scan drawer, clipboard copy.
 */

document.addEventListener('DOMContentLoaded', () => {
  const searchInput = document.getElementById('history-search');
  const rows = document.querySelectorAll('.history-row');

  // Client-side instant filter
  if (searchInput) {
    searchInput.addEventListener('input', (e) => {
      const q = e.target.value.toLowerCase().trim();

      rows.forEach((row) => {
        const text = row.innerText.toLowerCase();
        const drawerId = row.dataset.drawerId;
        const drawer = document.getElementById(drawerId);

        if (!q || text.includes(q)) {
          row.style.display = '';
        } else {
          row.style.display = 'none';
          if (drawer) drawer.style.display = 'none';
        }
      });
    });
  }

  // Row click to toggle drawer
  rows.forEach((row) => {
    row.addEventListener('click', (e) => {
      // Avoid toggling when clicking copy button directly
      if (e.target.closest('.copy-btn')) return;

      const drawerId = row.dataset.drawerId;
      const drawer = document.getElementById(drawerId);
      if (!drawer) return;

      const isOpen = drawer.style.display === 'table-row';
      // Close all drawers
      document.querySelectorAll('.history-drawer').forEach((d) => (d.style.display = 'none'));

      if (!isOpen) {
        drawer.style.display = 'table-row';
      }
    });
  });

  // Copy SHA-256 buttons
  document.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const hash = btn.dataset.hash;
      if (!hash) return;

      navigator.clipboard.writeText(hash).then(() => {
        const orig = btn.innerHTML;
        btn.innerText = 'Copied!';
        setTimeout(() => (btn.innerHTML = orig), 2000);
      });
    });
  });
});
