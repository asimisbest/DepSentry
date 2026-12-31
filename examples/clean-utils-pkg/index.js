// Clean utility module for URL slug generation.

function slugify(input) {
  return String(input || "")
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function truncate(input, maxLen = 80) {
  const s = String(input || "");
  return s.length <= maxLen ? s : s.slice(0, maxLen - 3) + "...";
}

module.exports = { slugify, truncate };
