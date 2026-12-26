package intent

import (
	"slices"
	"strings"
)

// The intent table names the task, so that whoever approves an envelope reads
// "Change or migrate the database schema or its data" and not "no recognized
// task type". It never adds to what the envelope allows. That comes from the
// short lists in rules.go, whose phrases name an operation outright, and from
// the two requests in requests.go. The analysis carries it apart from the task
// type (see Needs). A wrong entry here therefore costs a wrong label. A
// property test in internal/envelope holds every envelope to what those give.
//
// One reading does narrow an envelope: a prompt that only asks for an answer
// becomes code-review, which leaves the workspace out of what may be changed.

// Task types the table adds to those in rules.go.
const (
	TaskTypeTestWrite     = "test-write"
	TaskTypeDeploy        = "deploy"
	TaskTypeSecurityAudit = "security-audit"
	TaskTypeLintFormat    = "lint-format"
	TaskTypePerformance   = "performance"
	TaskTypeDatabase      = "database"
	TaskTypeContainer     = "container"
	TaskTypeCIConfig      = "ci-config"
	TaskTypeScaffold      = "scaffold"
	TaskTypeRunApp        = "run-app"

	// The general types are read only when none of the others match.
	TaskTypeBugFix     = "bug-fix"
	TaskTypeCodeEdit   = "code-edit"
	TaskTypeCodeReview = "code-review"
)

// confidenceGeneral is a general type's confidence: a reading of the prompt's
// verbs and objects rather than of a named task.
const confidenceGeneral = 0.75

// specificOrder is precedence among the specific types: the first one matched
// names the task and the rest become an ambiguity. The types of rules.go keep
// their order there, so every reading the corpus pins stays as it was.
var specificOrder = []string{
	TaskTypeDependencyInstall, TaskTypeTestWrite, TaskTypeTest, TaskTypeBuild, TaskTypeDeploy,
	TaskTypeGitOperation, TaskTypeRefactor, TaskTypeDocsEdit, TaskTypeSecurityAudit,
	TaskTypeLintFormat, TaskTypePerformance, TaskTypeDatabase, TaskTypeContainer,
	TaskTypeCIConfig, TaskTypeScaffold, TaskTypeRunApp,
}

// generalOrder is precedence among the general types. The first match wins
// alone: reading is part of every fix and every edit, so a lower type adds
// nothing an approver needs to weigh.
var generalOrder = []string{TaskTypeBugFix, TaskTypeCodeEdit, TaskTypeCodeReview}

// subsumes drops a matched type that another matched type already covers, so
// "write unit tests" is test writing rather than an ambiguity with running them.
var subsumes = map[string][]string{
	TaskTypeTestWrite: {TaskTypeTest},
}

// intentRule is one recognised kind of request.
type intentRule struct {
	name     string
	taskType string

	// phrases match on word boundaries; a phrase holding punctuation (a path,
	// a flag, a file name) matches as written.
	phrases []string

	// starts are verbs that match where a request puts its verb, so that
	// "deploy it" matches and "fix the deploy script" does not.
	starts []string

	// verbs and objects match as a pair: any verb, and any object within the
	// few words after it. A verb also matches in its common inflections.
	verbs   []string
	objects []string
	// anywhere lets the object stand anywhere in the prompt.
	anywhere bool

	// pathObject lets a file or path named in the prompt stand in for an object;
	// fileObject lets only a named file, never a directory, stand in for one.
	pathObject bool
	fileObject bool

	// What verbs and objects come to once inflected, filled in by compiled so
	// that a prompt is read with one lookup per word.
	verbForms, objectForms map[string]bool
	longObjects            [][]string
}

// near is how many words after its verb an object is looked for.
const near = 4

var intentTable = compiled([]intentRule{
	// --- dependency-install -------------------------------------------------
	{name: "dependency-add", taskType: TaskTypeDependencyInstall, phrases: []string{
		"add a package", "add the package", "add a library", "add the library", "install a package",
		"install the package", "install a library", "install the library", "yarn add", "pnpm add", "npm i",
		"go get", "cargo add", "poetry add", "pipenv install", "pip3 install", "gem install",
		"composer require", "dotnet add package"}},
	{name: "dependency-update", taskType: TaskTypeDependencyInstall, phrases: []string{
		"bump the dependencies", "bump dependencies", "bump the version of", "update the packages",
		"update packages", "upgrade the packages", "upgrade packages", "update the libraries",
		"upgrade the libraries", "update all packages", "update outdated packages", "npm update",
		"npm outdated", "yarn upgrade", "go get -u", "cargo update", "poetry update", "to the latest version",
		"latest version of", "upgrade the framework", "upgrade the sdk", "upgrade the library"}},
	{name: "dependency-remove", taskType: TaskTypeDependencyInstall, phrases: []string{
		"remove the dependency", "remove the package", "uninstall the package", "uninstall the dependency",
		"npm uninstall", "pip uninstall", "yarn remove", "cargo remove", "remove unused dependencies",
		"prune dependencies"}},
	{name: "dependency-lockfile", taskType: TaskTypeDependencyInstall, phrases: []string{
		"update the lockfile", "regenerate the lockfile", "fix the lockfile", "lock file", "lockfile",
		"update go.sum", "go mod verify"}},
	{name: "dependency-conflict", taskType: TaskTypeDependencyInstall, phrases: []string{
		"dependency conflict", "dependency conflicts", "version conflict", "peer dependency",
		"peer dependencies", "resolve the dependency", "fix the dependency"}},
	{name: "dependency-vendor", taskType: TaskTypeDependencyInstall, phrases: []string{
		"vendor the dependencies", "go mod vendor", "vendor directory"}},
	{name: "dependency-reinstall", taskType: TaskTypeDependencyInstall, phrases: []string{
		"reinstall", "clean install", "fresh install"}},
	{name: "dependency-environment", taskType: TaskTypeDependencyInstall, phrases: []string{
		"set up the environment", "set up the dev environment", "set up a virtualenv", "create a virtualenv",
		"create a virtual environment", "pip install -r", "install the requirements", "install requirements",
		"conda install", "conda env create", "poetry install", "uv sync", "uv pip install"}},

	// --- test-write ---------------------------------------------------------
	{name: "tests-write", taskType: TaskTypeTestWrite, phrases: []string{
		"write tests", "write unit tests", "add tests", "add unit tests", "add test cases", "add more tests",
		"write test cases", "generate tests", "generate unit tests"},
		verbs:   []string{"write", "add", "create", "generate"},
		objects: []string{"test", "unit test", "test case", "spec", "test file", "testcase"}},
	{name: "tests-coverage", taskType: TaskTypeTestWrite, phrases: []string{
		"increase test coverage", "improve test coverage", "improve coverage", "increase coverage",
		"100% coverage", "untested code", "missing tests"}},
	{name: "tests-integration", taskType: TaskTypeTestWrite, phrases: []string{
		"write integration tests", "add integration tests", "add e2e tests", "write e2e tests",
		"write end-to-end tests", "add end-to-end tests"}},
	{name: "tests-regression", taskType: TaskTypeTestWrite, phrases: []string{
		"add a regression test", "write a regression test", "add a test for the bug",
		"reproduce the bug in a test"}},
	{name: "tests-doubles", taskType: TaskTypeTestWrite, phrases: []string{
		"add mocks", "create mocks", "write mocks", "add fixtures", "create test fixtures",
		"table-driven tests", "property-based tests", "add a fuzz test", "fuzz test", "snapshot tests"}},

	// --- test ---------------------------------------------------------------
	{name: "tests-run", taskType: TaskTypeTest, phrases: []string{
		"run the test", "run all tests", "run all the tests", "run the unit tests", "run the integration tests",
		"run the e2e tests", "run the end-to-end tests", "run the specs", "execute the tests",
		"execute the test suite", "run the suite", "npx jest",
		"dotnet test", "mvn test", "gradle test", "smoke test"},
		verbs:   []string{"run", "rerun", "execute", "use"},
		objects: []string{"jest", "vitest", "mocha", "rspec", "phpunit", "tox", "nox", "ctest"}},
	{name: "tests-check", taskType: TaskTypeTest, phrases: []string{
		"check if the tests pass", "check that the tests pass", "make sure the tests pass",
		"make sure tests pass", "do the tests pass", "are the tests passing", "verify the tests",
		"tests still pass"}},
	{name: "tests-failing", taskType: TaskTypeTest, phrases: []string{
		"the tests are failing", "tests are failing", "test is failing", "tests fail", "test fails",
		"flaky test", "flaky tests", "broken test", "broken tests", "fix the test", "fix the tests"}},
	{name: "tests-coverage-report", taskType: TaskTypeTest, phrases: []string{
		"coverage report", "run coverage", "measure coverage", "check coverage", "code coverage",
		"test coverage"}},
	{name: "tests-single", taskType: TaskTypeTest, phrases: []string{
		"run this test", "run the test file", "run a single test", "rerun the failed tests",
		"re-run the tests", "rerun the tests"}},
	{name: "tests-checks", taskType: TaskTypeTest, phrases: []string{
		"run the checks", "run all checks", "make check", "run pre-commit"}},

	// --- build --------------------------------------------------------------
	{name: "build-target", taskType: TaskTypeBuild, phrases: []string{
		"build the app", "build the application", "build the code", "build the binary", "build the binaries",
		"build the package", "build the library", "build the frontend", "build the backend", "build the site"}},
	{name: "build-tool", taskType: TaskTypeBuild, phrases: []string{
		"make all", "mvn package", "gradle build", "./gradlew", "gradlew build",
		"vite build", "next build", "dotnet build", "bazel build"},
		verbs:   []string{"run", "rerun", "execute", "use"},
		objects: []string{"cmake", "ninja", "webpack", "msbuild"}},
	{name: "build-release", taskType: TaskTypeBuild, starts: []string{"minify"}, phrases: []string{
		"production build", "build for production", "release build", "build a release", "optimized build",
		"bundle the"}},
	{name: "build-compile", taskType: TaskTypeBuild, starts: []string{"compile", "recompile"}, phrases: []string{
		"compile it", "compile everything", "cross-compile", "cross compile"}},
	{name: "build-clean", taskType: TaskTypeBuild, starts: []string{"rebuild"}, phrases: []string{
		"clean build", "clean the build", "clean and rebuild", "rebuild the project", "make clean",
		"clear the build cache", "build artifacts"}},

	// --- deploy -------------------------------------------------------------
	{name: "deploy-app", taskType: TaskTypeDeploy, starts: []string{"deploy", "redeploy"}, phrases: []string{"deploy to",
		"deploy to production", "push to production",
		"release to production", "ship it", "go live", "roll out"}},
	{name: "deploy-publish", taskType: TaskTypeDeploy, phrases: []string{
		"publish the package", "publish to npm", "npm publish", "publish to pypi", "twine upload",
		"cargo publish", "gem push", "release a new version", "cut a release", "create a release"}},
	{name: "deploy-infrastructure", taskType: TaskTypeDeploy, phrases: []string{
		"terraform apply", "terraform plan", "pulumi up", "cdk deploy",
		"provision the", "ansible-playbook"},
		verbs:   []string{"run", "apply", "provision"},
		objects: []string{"terraform", "ansible", "cloudformation", "pulumi"}},
	{name: "deploy-kubernetes", taskType: TaskTypeDeploy, phrases: []string{
		"kubectl apply", "helm install", "helm upgrade", "apply the manifests",
		"deploy to kubernetes", "deploy to the cluster"},
		verbs:   []string{"run"},
		objects: []string{"kubectl"}},
	{name: "deploy-platform", taskType: TaskTypeDeploy, phrases: []string{"to heroku", "to vercel", "to netlify", "to aws",
		"firebase deploy", "fly deploy", "serverless deploy",
		"gcloud app deploy", "aws s3 sync", "rollback the deployment", "roll back the deployment"}},

	// --- git-operation ------------------------------------------------------
	{name: "git-pull-request", taskType: TaskTypeGitOperation, phrases: []string{
		"open a pull request", "create a pull request", "make a pull request", "submit a pull request",
		"raise a pull request", "open a pr", "create a pr", "make a pr", "raise a pr", "submit a pr",
		"gh pr create", "merge request"}},
	{name: "git-merge-conflict", taskType: TaskTypeGitOperation, phrases: []string{
		"merge conflict", "merge conflicts", "resolve the conflicts", "resolve conflicts", "fix the conflicts",
		"conflict markers"}},
	{name: "git-history", taskType: TaskTypeGitOperation, phrases: []string{
		"squash the commits", "squash commits", "amend the commit", "amend the last commit",
		"revert the commit", "revert the last commit", "undo the last commit", "rewrite history",
		"interactive rebase", "rebase on", "rebase onto"}},
	{name: "git-branch", taskType: TaskTypeGitOperation, phrases: []string{
		"create a new branch", "switch to branch", "switch branches", "check out the branch",
		"checkout the branch", "delete the branch", "rename the branch", "list the branches", "new branch"}},
	{name: "git-sync", taskType: TaskTypeGitOperation, phrases: []string{"pull the latest from", "pull the latest changes", "pull latest changes", "fetch the latest changes", "fetch the latest commits", "pull from origin", "pull from upstream", "fetch from origin", "fetch upstream",
		"sync with upstream", "sync with main",
		"git fetch", "clone the repo", "clone the repository", "git clone"}},
	{name: "git-push", taskType: TaskTypeGitOperation, phrases: pushPhrases},
	{name: "git-commit", taskType: TaskTypeGitOperation, phrases: []string{
		"commit my changes", "commit these changes", "commit everything", "commit all changes",
		"make a commit", "write a commit message", "commit message", "git add"}},
	{name: "git-inspect", taskType: TaskTypeGitOperation, phrases: []string{
		"git status", "git log", "git diff", "git blame", "show the diff", "show me the diff",
		"recent commits", "commit history", "who changed"}},
	{name: "git-tag-stash", taskType: TaskTypeGitOperation, phrases: []string{
		"create a tag", "tag the release", "tag a release", "git tag", "stash the changes", "git stash",
		"cherry pick", "git bisect", "bisect"}},

	// --- refactor -----------------------------------------------------------
	{name: "refactor-structure", taskType: TaskTypeRefactor, phrases: []string{
		"restructure", "reorganise", "modularize", "modularise", "decouple", "split the file",
		"split the module", "split into", "break up the", "move the file", "move the class",
		"move the module", "folder structure"}},
	{name: "refactor-duplication", taskType: TaskTypeRefactor, phrases: []string{
		"deduplicate", "remove duplication", "duplicate code", "dry up", "consolidate the"}},
	{name: "refactor-extract", taskType: TaskTypeRefactor, phrases: []string{
		"extract a function", "extract a method", "extract method", "extract the logic", "inline the"}},
	{name: "refactor-naming", taskType: TaskTypeRefactor, phrases: []string{
		"rename variables", "rename the variables", "rename all", "better names", "improve naming",
		"naming conventions"}},
	{name: "refactor-cleanup", taskType: TaskTypeRefactor, phrases: []string{
		"clean up", "cleanup", "tidy up", "improve readability", "make the code cleaner",
		"make it more readable", "simplify", "modernize", "modernise", "code smell", "code smells",
		"technical debt", "tech debt", "dead code", "unused code"}},

	// --- docs-edit ----------------------------------------------------------
	{name: "docs-write", taskType: TaskTypeDocsEdit, phrases: []string{
		"write documentation", "write docs", "write the docs", "add documentation", "document the",
		"document this", "documentation for"}},
	{name: "docs-comments", taskType: TaskTypeDocsEdit, phrases: []string{
		"add comments", "add code comments", "comment the code", "add inline comments", "jsdoc", "javadoc",
		"godoc", "doc comments", "doc comment"}},
	{name: "docs-project-files", taskType: TaskTypeDocsEdit, phrases: []string{
		"contributing.md", "contributing guide", "license file", "add a license", "code of conduct",
		"security.md", "release notes", "api docs", "api documentation", "openapi spec", "swagger"}},
	{name: "docs-guides", taskType: TaskTypeDocsEdit, phrases: []string{
		"write a tutorial", "write a guide", "how-to guide", "getting started", "usage examples",
		"add examples", "write examples", "update the wiki"}},
	{name: "docs-diagrams", taskType: TaskTypeDocsEdit, phrases: []string{
		"architecture diagram", "add a diagram", "mermaid diagram", "draw a diagram", "sequence diagram"}},
	{name: "docs-proofread", taskType: TaskTypeDocsEdit, phrases: []string{"grammar mistakes",
		"typos in the docs", "spelling mistakes", "fix spelling", "fix the spelling", "proofread"}},

	// --- security-audit -----------------------------------------------------
	{name: "audit-dependencies", taskType: TaskTypeSecurityAudit, phrases: []string{"dependabot alerts",
		"npm audit", "yarn audit", "pnpm audit", "pip-audit", "pip audit", "cargo audit", "govulncheck",
		"safety check", "snyk", "osv-scanner", "audit the dependencies", "audit dependencies",
		"dependency audit", "audit the packages", "vulnerable dependencies", "vulnerable packages"}},
	{name: "audit-vulnerabilities", taskType: TaskTypeSecurityAudit, phrases: []string{
		"check for vulnerabilities", "scan for vulnerabilities", "vulnerability scan", "known vulnerabilities",
		"security vulnerabilities", "cve", "cves", "run an audit", "run a security audit", "security audit",
		"security scan", "run a security scan"}},
	{name: "audit-code", taskType: TaskTypeSecurityAudit, phrases: []string{
		"security review", "audit the code", "audit the codebase", "code audit", "security issues",
		"security bugs", "security flaws", "find vulnerabilities in the code", "insecure code",
		"threat model", "owasp"}},
	{name: "audit-injection", taskType: TaskTypeSecurityAudit, phrases: []string{
		"sql injection", "xss", "cross-site scripting", "csrf", "command injection", "path traversal",
		"ssrf", "insecure deserialization"}},
	{name: "audit-static-analysis", taskType: TaskTypeSecurityAudit, phrases: []string{
		"static analysis", "sast", "semgrep", "gosec", "codeql", "sonarqube", "brakeman"},
		verbs:   []string{"run", "rerun", "execute", "use"},
		objects: []string{"bandit", "sonar"}},
	{name: "audit-secrets", taskType: TaskTypeSecurityAudit, phrases: []string{
		"scan for secrets", "find secrets", "hardcoded secrets", "hard-coded secrets",
		"hardcoded credentials", "hardcoded passwords", "leaked keys", "exposed api keys", "exposed secrets",
		"api keys in the code", "gitleaks", "trufflehog", "detect-secrets"}},
	{name: "audit-licenses", taskType: TaskTypeSecurityAudit, phrases: []string{
		"check the licenses", "check licenses", "license audit", "licence audit", "license compliance",
		"license check"}},
	{name: "audit-hardening", taskType: TaskTypeSecurityAudit, phrases: []string{
		"audit the permissions", "check file permissions", "insecure permissions", "audit the config",
		"security headers", "harden the", "hardening"}},

	// --- lint-format --------------------------------------------------------
	{name: "lint-run", taskType: TaskTypeLintFormat, phrases: []string{
		"run the linter", "run linter", "run the linters", "run lint", "lint the code", "lint the project",
		"lint the files", "lint it", "go vet"},
		verbs:   []string{"run", "rerun", "execute", "use", "fix"},
		objects: []string{"eslint", "golangci-lint", "flake8", "pylint", "ruff", "clippy", "rubocop", "shellcheck", "stylelint", "tslint", "ktlint", "swiftlint", "hadolint", "markdownlint", "yamllint", "linter"}},
	{name: "lint-fix", taskType: TaskTypeLintFormat, phrases: []string{
		"fix lint errors", "fix the lint", "lint errors", "lint warnings", "lint issues"}},
	{name: "lint-types", taskType: TaskTypeLintFormat, phrases: []string{
		"type check", "typecheck", "type-check", "type errors", "tsc --noemit"},
		verbs:   []string{"run", "rerun", "execute", "use", "fix"},
		objects: []string{"mypy", "pyright"}},
	{name: "format-run", taskType: TaskTypeLintFormat, starts: []string{"reformat"}, phrases: []string{
		"format the code", "format the file", "format the files", "format it", "format everything",
		"run prettier", "prettier --write", "with prettier", "go fmt",
		"run black", "format with black", "cargo fmt"},
		verbs:   []string{"run", "rerun", "execute", "use", "format"},
		objects: []string{"gofmt", "goimports", "isort", "rustfmt", "clang-format", "autopep8", "yapf"}},
	{name: "format-fix", taskType: TaskTypeLintFormat, phrases: []string{
		"fix the formatting", "fix formatting", "formatting issues", "fix indentation", "fix the indentation",
		"trailing whitespace", "line endings", "tabs to spaces"}},
	{name: "format-imports", taskType: TaskTypeLintFormat, phrases: []string{
		"sort the imports", "sort imports", "organize imports", "organise imports", "fix the imports",
		"remove unused imports", "unused imports"}},
	{name: "lint-style", taskType: TaskTypeLintFormat, phrases: []string{
		"code style", "style guide", "coding standards"}},

	// --- performance --------------------------------------------------------
	{name: "perf-profile", taskType: TaskTypePerformance, starts: []string{"profile"}, phrases: []string{
		"profile the", "profiling", "pprof", "flame graph", "flamegraph", "cpu profile",
		"memory profile", "heap profile"}},
	{name: "perf-benchmark", taskType: TaskTypePerformance, starts: []string{"benchmark"}, phrases: []string{
		"run the benchmarks", "run benchmarks", "benchmarks", "-bench",
		"load test", "load testing", "stress test"},
		verbs:   []string{"run", "rerun", "execute", "use"},
		objects: []string{"k6", "locust", "jmeter", "hyperfine"}},
	{name: "perf-optimise", taskType: TaskTypePerformance, phrases: []string{"run faster", "go faster",
		"optimize performance", "optimise performance", "improve performance", "performance issue",
		"performance issues", "speed up", "make it faster", "too slow", "is slow",
		"reduce latency", "hot path"},
		verbs:   []string{"reduce", "lower", "improve", "measure", "find", "fix", "remove", "cut", "increase"},
		objects: []string{"latency", "throughput", "bottleneck", "response time"}},
	{name: "perf-memory", taskType: TaskTypePerformance, phrases: []string{
		"memory leak", "memory usage", "reduce memory", "out of memory", "high cpu", "cpu usage",
		"garbage collection", "reduce allocations"}},
	{name: "perf-queries", taskType: TaskTypePerformance, phrases: []string{
		"slow query", "slow queries", "optimize the query", "optimise the query", "query performance",
		"add an index", "add indexes", "n+1", "explain analyze"}},
	{name: "perf-frontend-caching", taskType: TaskTypePerformance, phrases: []string{
		"bundle size", "reduce the bundle", "lazy load", "lazy loading", "code splitting", "add caching",
		"add a cache", "caching layer", "memoize", "memoization"}},

	// --- database -----------------------------------------------------------
	{name: "db-migrate", taskType: TaskTypeDatabase, phrases: []string{
		"run the migrations", "run migrations", "migrate the database", "database migration",
		"db migration", "apply the migrations", "pending migrations", "manage.py migrate", "rake db:migrate",
		"prisma migrate", "knex migrate", "migrate up", "migrate down"},
		verbs:   []string{"run", "rerun", "execute", "use"},
		objects: []string{"alembic", "flyway", "liquibase"}},
	{name: "db-new-migration", taskType: TaskTypeDatabase, phrases: []string{
		"create a migration", "write a migration", "add a migration", "generate a migration",
		"new migration", "makemigrations"}},
	{name: "db-schema", taskType: TaskTypeDatabase, phrases: []string{
		"update the schema", "change the schema", "database schema", "db schema", "add a column",
		"add a table", "create a table", "drop a column", "rename a column", "alter table", "foreign key",
		"prisma schema"}},
	{name: "db-data", taskType: TaskTypeDatabase, phrases: []string{
		"seed the database", "seed data", "reset the database", "backup the database", "dump the database",
		"restore the database", "connect to the database", "database connection", "connection string",
		"sql query", "write a query"},
		verbs:   []string{"query", "seed", "dump", "restore", "reset", "connect"},
		objects: []string{"psql", "mysql", "sqlite", "mongodb", "redis", "postgres"}},
	{name: "db-models", taskType: TaskTypeDatabase, phrases: []string{
		"orm model", "add a model", "create a model", "update the model", "django model", "models.py",
		"data access layer"}},

	// --- container ----------------------------------------------------------
	{name: "container-build", taskType: TaskTypeContainer, phrases: []string{
		"docker build", "build the docker image", "build the image", "build a docker image",
		"build the container", "docker image", "podman build", "buildx"}},
	{name: "container-run", taskType: TaskTypeContainer, phrases: []string{
		"docker run", "docker compose", "docker-compose up", "compose up", "run the container",
		"start the container", "start the containers", "run the containers", "podman run", "docker exec"}},
	{name: "container-files", taskType: TaskTypeContainer, phrases: []string{
		"multi-stage build", ".dockerignore", "dockerignore",
		"docker-compose.yml", "compose.yaml", "containerize", "containerise", "dockerize", "dockerise"},
		verbs:   []string{"write", "create", "add", "update", "change", "edit", "fix", "optimise", "optimize"},
		objects: []string{"dockerfile", "compose file"}},
	{name: "container-manifests", taskType: TaskTypeContainer, phrases: []string{
		"kubernetes manifest", "k8s manifest", "helm chart", "deployment.yaml", "kustomize",
		"write the manifests"}},
	{name: "container-registry", taskType: TaskTypeContainer, phrases: []string{
		"push the image", "docker push", "tag the image", "container registry", "docker hub", "dockerhub"}},

	// --- ci-config ----------------------------------------------------------
	{name: "ci-github", taskType: TaskTypeCIConfig, phrases: []string{
		"github actions", "github action", "github workflow", ".github/workflows", "workflow file",
		"actions workflow"}},
	{name: "ci-pipeline", taskType: TaskTypeCIConfig, phrases: []string{
		"ci pipeline", "ci/cd", "ci config", "ci configuration", "continuous integration", "set up ci",
		"add ci", "pipeline config"}},
	{name: "ci-other", taskType: TaskTypeCIConfig, phrases: []string{"jenkins pipeline", "jenkins job", "travis ci",
		"gitlab ci", ".gitlab-ci.yml", "gitlab-ci", "jenkinsfile", "circleci",
		"azure pipelines", "bitbucket pipelines", "buildkite"}},
	{name: "ci-failing", taskType: TaskTypeCIConfig, phrases: []string{
		"fix the ci", "ci is failing", "ci failing", "ci is red", "the build is red", "pipeline is failing",
		"failing pipeline", "fix the pipeline", "ci job", "the workflow is failing", "failing workflow"}},

	// --- scaffold -----------------------------------------------------------
	{name: "scaffold-project", taskType: TaskTypeScaffold, phrases: []string{"generate boilerplate", "generate the boilerplate",
		"create a new project", "start a new project", "new project", "initialize a project",
		"initialize the project", "initialize a new", "init a new", "set up a new project", "scaffold",
		"bootstrap a", "starter template", "project template", "project skeleton",
		"from scratch"}},
	{name: "scaffold-generator-npm", taskType: TaskTypeScaffold, phrases: []string{
		"create-react-app", "create react app", "npx create", "npm create", "yarn create", "pnpm create",
		"create-next-app", "vite create", "ng new", "nest new", "expo init"}},
	{name: "scaffold-generator-template", taskType: TaskTypeScaffold, phrases: []string{
		"cookiecutter", "degit"}},
	{name: "scaffold-generator-local", taskType: TaskTypeScaffold, phrases: []string{
		"npm init", "django-admin startproject", "startproject", "startapp", "rails new", "cargo new",
		"cargo init", "go mod init", "dotnet new"}},
	{name: "scaffold-component", taskType: TaskTypeScaffold,
		verbs: []string{"create", "add", "generate", "scaffold", "make", "write"},
		objects: []string{"component", "page", "screen", "view", "module", "package", "service", "controller",
			"handler", "endpoint", "route", "class", "widget", "middleware", "plugin", "helper", "library",
			"sdk", "crate", "api"}},
	{name: "scaffold-program", taskType: TaskTypeScaffold,
		verbs: []string{"write", "create", "generate", "make"},
		objects: []string{"script", "program", "tool", "cli", "utility", "bot", "website", "site", "app",
			"application", "game", "prototype", "poc", "proof of concept"}},
	{name: "scaffold-file", taskType: TaskTypeScaffold, phrases: []string{
		"create a new file", "add a new file", "new file", "create a file", "create the file",
		"create a config file", "add a config file", "generate a config"}},
	{name: "scaffold-api", taskType: TaskTypeScaffold, phrases: []string{
		"create an api", "build an api", "crud endpoints", "create a crud"},
		verbs:   []string{"build", "create", "write", "make"},
		objects: []string{"rest api", "graphql api", "crud api"}},

	// --- run-app ------------------------------------------------------------
	{name: "run-program", taskType: TaskTypeRunApp, fileObject: true,
		verbs: []string{"run", "start", "launch", "execute", "serve"},
		objects: []string{"app", "application", "server", "service", "script", "program", "binary", "cli",
			"website", "site", "bot", "worker", "simulation", "game", "demo", "main"}},
	{name: "run-dev-server", taskType: TaskTypeRunApp, phrases: []string{
		"npm start", "npm run dev", "npm run start", "yarn dev", "yarn start", "pnpm dev", "go run",
		"cargo run", "runserver", "flask run", "uvicorn", "gunicorn", "rails server", "dotnet run",
		"bootrun", "nodemon", "dev server", "development server", "local server"}},
	{name: "run-notebook", taskType: TaskTypeRunApp, phrases: []string{
		"run the notebook"},
		verbs:   []string{"run", "open", "start"},
		objects: []string{"jupyter", "ipython", "notebook"}},
	{name: "run-job", taskType: TaskTypeRunApp, phrases: []string{
		"make run", "run the job", "run the cron job", "run the worker", "execute the command",
		"run the command"}},

	// --- bug-fix (general) --------------------------------------------------
	{name: "fix-error", taskType: TaskTypeBugFix,
		verbs: []string{"fix", "debug", "resolve", "repair", "solve", "troubleshoot", "diagnose",
			"investigate", "correct", "patch", "address"},
		objects: []string{"bug", "error", "issue", "exception", "crash", "failure", "problem", "panic",
			"traceback", "stack trace", "stacktrace", "warning", "regression", "segfault", "defect", "glitch",
			"build", "compile error", "compilation error", "null pointer", "nil pointer", "deadlock",
			"race condition"}},
	{name: "fix-symptom", taskType: TaskTypeBugFix, phrases: []string{
		"not working", "doesn't work", "does not work", "isn't working", "is not working", "stopped working",
		"is broken", "it's broken", "throws an error", "throws an exception", "getting an error",
		"returns an error", "keeps crashing", "it crashes", "segmentation fault", "null pointer",
		"nil pointer", "undefined is not", "cannot read property", "module not found", "unexpected behavior",
		"unexpected behaviour", "wrong output", "wrong result", "incorrect result", "infinite loop",
		"off by one", "off-by-one"}},
	{name: "fix-find", taskType: TaskTypeBugFix, phrases: []string{
		"find and fix", "find the bug", "find the error", "find the issue", "track down", "root cause",
		"what's wrong", "what is wrong", "what's the issue", "what is the issue", "what is the problem",
		"what's the problem", "check and fix",
		"look into", "figure out why", "debug the", "debugging"}},
	{name: "fix-question", taskType: TaskTypeBugFix, anywhere: true,
		verbs: []string{"why"},
		objects: []string{"error", "fail", "failing", "crash", "slow", "wrong", "broken", "hang", "leak", "not",
			"isn't", "doesn't", "won't", "can't"}},
	{name: "fix-error-output", taskType: TaskTypeBugFix, phrases: []string{
		"error message", "error log", "the logs show", "exit code", "status code 500", "500 error",
		"404 error", "http 500"}},

	// --- code-edit (general) ------------------------------------------------
	{name: "edit-file", taskType: TaskTypeCodeEdit, pathObject: true, phrases: []string{
		"make changes to", "make a change to", "make the following change", "apply the change",
		"apply this change", "apply the patch", "apply this diff", "in the file", "in this file",
		"edit the file", "modify the file", "update the file", "change the file"},
		verbs: []string{"change", "modify", "edit", "update", "alter", "tweak", "adjust", "rewrite",
			"replace", "insert", "append", "prepend", "set", "add", "make"}},
	{name: "edit-feature", taskType: TaskTypeCodeEdit, phrases: []string{
		"implement", "add a feature", "add the feature", "new feature", "feature request", "add support for",
		"support for", "add the ability", "allow users to", "let users", "make it possible", "add an option",
		"add a flag", "add a setting", "add a parameter", "add an argument", "add a field", "add a property",
		"add a method", "add a function", "add a button"}},
	{name: "edit-behaviour", taskType: TaskTypeCodeEdit,
		verbs: []string{"change", "modify", "update", "tweak", "adjust", "make", "set", "increase", "decrease",
			"raise", "lower", "limit", "enable", "disable"},
		objects: []string{"function", "method", "class", "struct", "variable", "constant", "field", "config",
			"configuration", "setting", "option", "flag", "parameter", "argument", "timeout", "port",
			"threshold", "default", "value", "message", "text", "label", "title", "string", "color", "colour",
			"style", "css", "layout", "ui", "button", "logic", "behavior", "behaviour", "logging", "log level",
			"validation", "error handling", "retry", "header", "response", "request", "endpoint", "route",
			"handler", "template", "translation", "env var", "environment variable", "version"}},
	{name: "edit-crosscutting", taskType: TaskTypeCodeEdit, phrases: []string{
		"add logging", "add logs", "add error handling", "add validation", "add input validation",
		"add retries", "add a retry", "add authentication", "add auth", "add authorization",
		"add rate limiting", "add a rate limiter", "add a timeout", "add metrics", "add tracing",
		"internationalization", "localization", "add translations", "add dark mode", "accessibility",
		"a11y"}},
	{name: "edit-migrate", taskType: TaskTypeCodeEdit, phrases: []string{
		"migrate to", "migrate from", "upgrade to", "convert to", "convert from", "port to", "port the",
		"rewrite in", "translate to", "switch to", "replace with", "move from"}},
	{name: "edit-typo", taskType: TaskTypeCodeEdit, phrases: []string{
		"fix the typo", "fix typo", "typo", "remove the function", "delete the function", "remove the field",
		"remove the endpoint", "remove the feature", "remove the flag", "remove the option",
		"remove the code", "delete the code"}},
	{name: "edit-config", taskType: TaskTypeCodeEdit, phrases: []string{
		"update the config", "change the config", "edit the config", "update the configuration",
		"config file", "configuration file", "update the settings", "change the settings",
		"environment variables", "env vars", "package.json", "tsconfig", "settings.py",
		"application.properties", "bump the version", "update the version number"}},

	// --- code-review (general, reads only) ----------------------------------
	{name: "review-explain", taskType: TaskTypeCodeReview, pathObject: true, phrases: []string{
		"what does", "how does", "how do", "explain", "walk me through", "give me an overview",
		"an overview of", "help me understand", "tell me about the code", "tell me how", "what is this code",
		"eli5"},
		verbs: []string{"explain", "describe", "summarize", "summarise", "understand"},
		objects: []string{"code", "codebase", "function", "file", "module", "package", "class", "method",
			"repo", "repository", "project", "logic", "architecture", "flow", "algorithm", "implementation"}},
	{name: "review-feedback", taskType: TaskTypeCodeReview, phrases: []string{
		"code review", "review the code", "review my code", "review the pr", "review this pr",
		"review the pull request", "review my changes", "review the changes", "review this", "review the diff",
		"give feedback", "feedback on", "critique", "suggest improvements", "any suggestions",
		"what can be improved", "best practices"}},
	{name: "review-find", taskType: TaskTypeCodeReview, phrases: []string{
		"where is", "where are", "which file", "which files", "find where", "find all", "find usages",
		"find the usages", "find references", "find the definition", "go to definition", "who calls",
		"what calls", "callers of", "search for", "search the codebase", "grep for", "grep", "look for",
		"locate", "list all", "list the", "how many", "count the", "is there a", "are there any",
		"does the code"}},
	{name: "review-analyse", taskType: TaskTypeCodeReview,
		verbs: []string{"analyze", "analyse", "inspect", "examine", "assess", "evaluate", "check", "review"},
		objects: []string{"code", "codebase", "quality", "complexity", "architecture", "design", "dependencies",
			"structure", "project", "repo", "repository", "file", "function", "module"}},
	{name: "review-question", taskType: TaskTypeCodeReview, phrases: []string{
		"can you tell me", "i want to know", "is it safe to", "is this correct", "is this right",
		"does this look", "what would happen if", "what happens if", "how would i", "how should i",
		"how can i", "what's the best way", "what is the best way", "should i"}},
	{name: "review-todos", taskType: TaskTypeCodeReview, phrases: []string{
		"list the todos", "find the todos", "todo comments", "fixme comments"}},
})

// needsRemoteGit are the intents that make git talk to a server.
var needsRemoteGit = []string{"git-pull-request", "git-sync", "git-push"}

// likelyNeeds says what a matched intent usually needs.
func likelyNeeds(r intentRule) Needs {
	return Needs{
		InstallTools: r.taskType == TaskTypeDependencyInstall,
		GitRemote:    slices.Contains(needsRemoteGit, r.name),
		Workflows:    r.taskType == TaskTypeCIConfig,
		Credentials:  r.taskType == TaskTypeDeploy || r.name == "container-registry",
	}
}

// questionWords open a prompt that asks rather than instructs. Polite requests
// ("can you", "could you") are instructions and are not listed.
var questionWords = []string{"what", "where", "which", "how", "who", "whose", "why", "is", "are", "does", "did",
	"was", "were", "should", "has"}

// answerVerbs open a prompt that asks to be told something.
var answerVerbs = []string{"explain", "describe", "summarize", "summarise", "outline", "review", "critique",
	"analyze", "analyse", "inspect", "examine", "assess", "evaluate", "understand", "know", "locate", "list", "count"}

// openings are pairs of words that ask, and suggestions are pairs that look
// like a question and are a request.
var (
	openings = []string{"tell me", "walk me", "walk through", "find where", "find out",
		"do we", "do you", "do i", "do they", "do these", "do those", "do any",
		"when is", "when are", "when does", "when do", "when did", "when was", "when were", "when will"}
	suggestions = []string{"what about", "how about", "what if", "why not", "why don't", "what i", "what we"}
)

// courtesies may stand before the word that says what is asked.
var courtesies = []string{"please", "hey", "hi", "hello", "ok", "okay", "so", "claude", "can", "could", "would", "will",
	"you", "i", "i'd", "want", "need", "like", "to", "help", "me", "just", "first", "now", "quickly", "briefly", "kindly"}

// changeVerbs ask for a change where a request puts its verb.
var changeVerbs = []string{"fix", "add", "update", "change", "write", "create", "remove", "delete", "implement",
	"refactor", "rename", "replace", "rewrite", "convert", "edit", "modify", "improve", "install", "uninstall",
	"generate", "insert", "append", "adjust", "tweak", "apply", "clean", "tidy", "upgrade", "downgrade", "bump",
	"make", "set", "move", "correct", "resolve", "repair", "solve", "address", "optimise", "optimize", "simplify",
	"enable", "disable", "increase", "decrease", "reduce", "raise", "lower", "drop", "revert", "undo", "save", "put",
	"push", "commit", "merge", "rebase", "stash", "pull", "deploy", "publish", "release", "configure", "migrate",
	"port", "extract", "split", "format", "reformat", "patch", "document", "comment", "scaffold", "turn", "extend",
	"wrap", "introduce", "switch", "swap", "integrate", "wire", "translate", "polish", "finish", "complete",
	"continue", "proceed", "try", "ensure", "restructure", "reorganize", "reorganise", "consolidate"}

// runVerbs and runPhrases ask for something to be run, which writes its output
// beside the code. A command stands where the verb does: "then npm test".
var (
	runVerbs = []string{"run", "rerun", "execute", "launch", "start", "serve", "test", "build", "compile",
		"benchmark", "profile", "measure", "debug", "lint",
		"git", "npm", "npx", "yarn", "pnpm", "cargo", "go", "pip", "pytest", "docker", "kubectl", "terraform"}
	runPhrases = []string{"tests pass", "test pass", "tests passing", "tests fail", "test fail", "failing",
		"coverage", "it build", "this build", "code build", "project build",
		"it compile", "this compile", "code compile", "project compile"}
)

// leaders are words a request's verb may follow.
var leaders = []string{"and", "then", "please", "also", "to", "i", "you", "just", "now", "but", "or", "can", "could",
	"must", "let's", "lets", "help", "me", "quickly", "simply", "directly", "finally", "first", "next", "maybe", "kindly"}

// suggesters are words a verb ending in -ing follows when it is a request:
// "what about adding a cache".
var suggesters = []string{"about", "try", "start", "consider"}

// promptView is a prompt prepared once for every intent.
type promptView struct {
	p       string // normalized prompt
	tv      string // padded token view
	words   []word
	hasPath bool // the prompt names a file or a path
	hasFile bool // the prompt names a source file
}

// word is one word of a prompt, without the punctuation around it.
type word struct {
	text string
	// leads reports a place where a request puts its verb: the start of a
	// sentence, or after a word such as "and", "to" or "please".
	leads bool
	// gap is what stands between the word and the one before it.
	gap gap
}

// gap is the punctuation in front of a word.
type gap uint8

const (
	gapNone     gap = iota
	gapClause       // a comma, a colon, a bracket or a dash
	gapSentence     // the end of a sentence, or a new line
)

func newPromptView(raw string) promptView {
	p := normalize(raw)
	v := promptView{p: p, tv: tokenView(p)}
	for _, line := range strings.Split(strings.ToLower(raw), "\n") {
		leads, before := true, gapSentence
		for _, tok := range strings.Fields(line) {
			text := strings.Trim(tok, "\"'`<>()[]{},;:.!?*-")
			if text != "" {
				v.words = append(v.words, word{text, leads, before})
				before = gapNone
			}
			switch end := tok[len(tok)-1:]; {
			case strings.ContainsAny(end, ".;!?"):
				before = gapSentence
			case text == "" || strings.ContainsAny(end, ",:)"):
				before = max(before, gapClause)
			}
			leads = text == "" || strings.ContainsAny(tok[len(tok)-1:], ",;:.!?)") || slices.Contains(leaders, text)
		}
	}
	for _, h := range pathHints(p, nil) {
		v.hasPath = true
		if hasSourceExt(h) || hasExt(h, moreExts) {
			v.hasFile = true
		}
	}
	return v
}

func (r intentRule) matches(v promptView) bool {
	for _, ph := range r.phrases {
		if phraseIn(v, ph) {
			return true
		}
	}
	if v.asked(r.starts) {
		return true
	}
	for i, w := range v.words {
		if !r.verbForms[w.text] {
			continue
		}
		if (r.pathObject && v.hasPath) || (r.fileObject && v.hasFile) {
			return true
		}
		rest := v.words[i+1:]
		if len(rest) > near && !r.anywhere {
			rest = rest[:near]
		}
		for j := range rest {
			if r.objectAt(rest[j:]) {
				return true
			}
		}
		if r.anywhere {
			return false // the words after any later verb have been looked at
		}
	}
	return false
}

// asked reports one of verbs standing where a request puts its verb.
func (v promptView) asked(verbs []string) bool {
	for _, w := range v.words {
		if w.leads && slices.Contains(verbs, w.text) {
			return true
		}
	}
	return false
}

// changes reports a prompt that asks for a change, or for something to be run.
func (v promptView) changes() bool {
	if v.asked(changeVerbs) || v.asked(runVerbs) {
		return true
	}
	for _, ph := range runPhrases {
		if containsPhrase(v.tv, ph) {
			return true
		}
	}
	for i, w := range v.words {
		if i > 0 && strings.HasSuffix(w.text, "ing") && slices.Contains(suggesters, v.words[i-1].text) {
			return true
		}
	}
	return false
}

// opensAsking reports a prompt whose first words ask to be told something.
func (v promptView) opensAsking() bool {
	at := 0
	for at < len(v.words) && slices.Contains(courtesies, v.words[at].text) {
		at++
	}
	// "do i" and "tell me" hold a courtesy, so pairs are read from the first
	// word that is none.
	if at >= len(v.words) {
		return false
	}
	first, pair := v.words[at].text, ""
	if at+1 < len(v.words) {
		pair = first + " " + v.words[at+1].text
	}
	if slices.Contains(suggestions, pair) {
		return false
	}
	return slices.Contains(questionWords, first) || slices.Contains(answerVerbs, first) || slices.Contains(openings, pair)
}

// phraseIn matches a plain phrase on word boundaries, and a phrase holding
// punctuation as written, because the token view splits on that punctuation.
func phraseIn(v promptView, phrase string) bool {
	if strings.ContainsAny(phrase, ",.;:!?()\"'") {
		return strings.Contains(v.p, phrase)
	}
	return containsPhrase(v.tv, phrase)
}

// inflections are the endings a verb or an object may carry and still match:
// fix, fixes, fixed, fixing; test, tests; crash, crashes.
var inflections = []string{"", "s", "es", "ed", "d", "ing", "er", "ers"}

// compiled fills in the inflected forms of every rule.
func compiled(rules []intentRule) []intentRule {
	forms := func(words []string) map[string]bool {
		m := make(map[string]bool, len(words)*len(inflections))
		for _, w := range words {
			for _, end := range inflections {
				m[w+end] = true
			}
		}
		return m
	}
	for i := range rules {
		r := &rules[i]
		r.verbForms = forms(r.verbs)
		var single []string
		for _, o := range r.objects {
			if parts := strings.Fields(o); len(parts) > 1 {
				r.longObjects = append(r.longObjects, parts)
			} else {
				single = append(single, o)
			}
		}
		r.objectForms = forms(single)
	}
	return rules
}

// objectAt reports one of the rule's objects at the start of words. Of an
// object of several words, the last may be inflected.
func (r intentRule) objectAt(words []word) bool {
	if r.objectForms[words[0].text] {
		return true
	}
	for _, o := range r.longObjects {
		last := len(o) - 1
		if len(words) <= last || !slices.ContainsFunc(inflections, func(end string) bool { return words[last].text == o[last]+end }) {
			continue
		}
		if slices.EqualFunc(words[:last], o[:last], func(w word, part string) bool { return w.text == part }) {
			return true
		}
	}
	return false
}

// reading is what the intent table made of a prompt.
type reading struct {
	taskType    string
	confidence  float64
	ambiguities []string

	// asksOnly reports a prompt that asks for an answer and for no change.
	asksOnly bool

	// likely is what the matched intents usually need.
	likely Needs
}

// read names the task. named holds the types the short lists in rules.go
// matched, best first; one that adds to an envelope keeps its name, so that the
// approver reads the reason for it.
func read(v promptView, named []string) reading {
	hits := map[string]bool{}
	var likely Needs
	var symptom bool
	for _, t := range named {
		hits[t] = true
	}
	for _, r := range intentTable {
		if r.matches(v) {
			hits[r.taskType] = true
			likely = likely.with(likelyNeeds(r))
			symptom = symptom || r.name == "fix-symptom" || r.name == "fix-find" || r.name == "fix-question"
		}
	}
	matched := pick(specificOrder, hits)
	opens, changes := v.opensAsking(), v.changes()

	asks := !changes && !symptom &&
		(opens || hits[TaskTypeCodeReview] && len(matched) == 0 && !hits[TaskTypeBugFix] && !hits[TaskTypeCodeEdit])
	if asks {
		rd := reading{taskType: TaskTypeCodeReview, confidence: confidenceGeneral, asksOnly: true}
		if len(matched) > 0 {
			rd.ambiguities = []string{"read as a question, though the prompt also matches: " + strings.Join(matched, ", ")}
		}
		return rd
	}

	if len(named) > 0 && (named[0] == TaskTypeDependencyInstall || named[0] == TaskTypeGitOperation) {
		matched = append([]string{named[0]}, slices.DeleteFunc(matched, func(t string) bool { return t == named[0] })...)
	}
	switch len(matched) {
	case 0:
	case 1:
		return reading{taskType: matched[0], confidence: confidenceSingleMatch, likely: likely}
	default:
		return reading{taskType: matched[0], confidence: confidenceMultiMatch, likely: likely,
			ambiguities: []string{"prompt matches several task types: " + strings.Join(matched, ", ")}}
	}
	general := pick(generalOrder, hits)
	switch {
	case len(general) == 0:
		return reading{taskType: TaskTypeUnknown, confidence: confidenceNoMatch,
			ambiguities: []string{"no task type matched the prompt"}}
	case general[0] == TaskTypeCodeReview:
		// It asks for an answer and for a change too, so it may change things.
		return reading{taskType: TaskTypeCodeEdit, confidence: confidenceGeneral,
			ambiguities: []string{"the prompt asks a question and for work to be done; it is read as work"}}
	}
	return reading{taskType: general[0], confidence: confidenceGeneral}
}

// pick lists the matched types in order, without those another one covers.
func pick(order []string, hits map[string]bool) []string {
	var out []string
	for _, t := range order {
		if hits[t] {
			out = append(out, t)
		}
	}
	for t, covered := range subsumes {
		if hits[t] {
			out = slices.DeleteFunc(out, func(s string) bool { return slices.Contains(covered, s) })
		}
	}
	return out
}
