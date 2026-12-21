import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { locateLine, projectsFromTree } from "./import-folder.ts";
import { executeEntry } from "./runtime.ts";
import { analyzeSource } from "./analyze.ts";

describe("folder import", () => {
  it("bundles every script file into one scope and keeps line numbers per file", () => {
    const projects = projectsFromTree(
      [
        {
          path: "ops/appsscript.json",
          text: JSON.stringify({
            timeZone: "Europe/Madrid",
            oauthScopes: ["https://www.googleapis.com/auth/spreadsheets"],
            webapp: { executeAs: "USER_DEPLOYING", access: "ANYONE_ANONYMOUS" },
          }),
        },
        { path: "ops/Code.gs", text: "function ping() {\n  return pong();\n}\n" },
        { path: "ops/Lib.gs", text: "function pong() {\n  return 'ready';\n}\n" },
        { path: "ops/Index.html", text: "<p>Hi</p>" },
        { path: "ops/node_modules/pkg/skip.js", text: "function hidden() {}" },
      ],
      "upload",
    );

    assert.equal(projects.length, 1);
    const project = projects[0];
    assert.ok(project);
    assert.equal(project.name, "ops");
    assert.equal(project.files?.length, 3);
    assert.equal(project.manifest.webapp?.access, "ANYONE_ANONYMOUS");
    assert.equal(locateLine(project.files, 1)?.path, "ops/Code.gs");
    assert.equal(locateLine(project.files, 4)?.path, "ops/Lib.gs");
    assert.equal(locateLine(project.files, 4)?.line, 1);

    const outcome = executeEntry({
      source: project.source,
      entry: "ping",
      args: [],
      fixture: project.fixture,
      session: project.session,
    });
    assert.equal(outcome.returned, "ready");
    assert.ok(analyzeSource(project.source, project.manifest).some((item) => item.rule === "webapp-as-owner"));
  });

  it("splits a folder that holds more than one manifest", () => {
    const projects = projectsFromTree([
      { path: "mailer/appsscript.json", text: "{}" },
      { path: "mailer/Code.gs", text: "function a() { return 1; }" },
      { path: "booker/appsscript.json", text: "{}" },
      { path: "booker/Code.gs", text: "function b() { return 2; }" },
    ]);
    assert.deepEqual(
      projects.map((project) => project.name).sort(),
      ["booker", "mailer"],
    );
  });
});
