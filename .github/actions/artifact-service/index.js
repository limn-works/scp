const fs = require("fs");

const { ACTIONS_RESULTS_URL: url = "", ACTIONS_RUNTIME_TOKEN: token = "", GITHUB_OUTPUT: output } = process.env;
if (url && token) {
  console.log(`::add-mask::${token}`);
  fs.appendFileSync(output, `url=${url}\ntoken=${token}\n`);
} else {
  console.log("::warning::the runner names no artifact service, so waiting steps ask the API");
}
