import { appendFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';

export const runners = [
	'macos-15', 'macos-15-intel', 'ubuntu-22.04', 'ubuntu-22.04-arm', 'windows-latest', 'windows-11-arm',
];

// Only successful pushes of the tagged commit from this repository can supply release inputs.
async function mainRun(workflow, { repo, sha, get, wait }) {
	const file = workflow + '.yml';
	const url = `actions/workflows/${file}/runs?event=push&branch=main&head_sha=${sha}`;
	for (let attempt = 0; ; attempt++) {
		const { workflow_runs } = await get(url);
		const run = workflow_runs.find(item => item.path === '.github/workflows/' + file &&
			item.event === 'push' && item.head_branch === 'main' && item.head_sha === sha &&
			item.repository?.full_name === repo && item.head_repository?.full_name === repo);
		if (!run) return null;
		if (!Number.isSafeInteger(run.id) || run.id < 1) throw new Error('Invalid workflow run ID.');
		if (run.status === 'completed') {
			if (run.conclusion === 'success') return run.id;
			if (run.conclusion === 'cancelled') return null;
			throw new Error(`${file} run ${run.id} ended with ${run.conclusion}. Resolve the failed checks before publishing.`);
		}
		if (attempt >= 44) throw new Error(`Still waiting for ${file} run ${run.id}. Retry the release when it finishes.`);
		console.log(`Waiting for ${file} run ${run.id} to finish.`);
		await wait(30_000);
	}
}

export async function plan({ event, repo, sha, get, wait = sleep }) {
	if (event !== 'release') return { runners, ids: [], run: '', checkExtension: false };
	const [ci, run] = await Promise.all(['ci', 'native-release'].map(name =>
		mainRun(name, { repo, sha, get, wait })));
	const { artifacts } = run ? await get(`actions/runs/${run}/artifacts?per_page=100`) : { artifacts: [] };
	const ids = [];
	const missing = runners.filter(runner => {
		const matches = artifacts.filter(a => a.name === 'connector-' + runner && a.expired === false);
		if (!matches.length) return true;
		const [artifact] = matches;
		if (matches.length !== 1 || !Number.isSafeInteger(artifact.id) || artifact.id < 1 ||
			!/^sha256:[a-f0-9]{64}$/.test(artifact.digest) ||
			artifact.workflow_run?.id !== run || artifact.workflow_run?.head_sha !== sha) {
			throw new Error(`Invalid release artifact for ${runner} in run ${run}.`);
		}
		ids.push(artifact.id);
		return false;
	});
	return { runners: missing, ids, run: run ?? '', checkExtension: !ci };
}

if (import.meta.main) {
	const { GITHUB_EVENT_NAME: event, GITHUB_REPOSITORY: repo, GITHUB_SHA: sha, GH_TOKEN } = process.env;
	const get = async path => {
		const response = await fetch(`https://api.github.com/repos/${repo}/${path}`, {
			headers: { Authorization: 'Bearer ' + GH_TOKEN, Accept: 'application/vnd.github+json' },
			signal: AbortSignal.timeout(20_000),
		});
		if (!response.ok) throw new Error(`Actions lookup failed for ${path} (HTTP ${response.status}).`);
		return response.json();
	};
	const result = await plan({ event, repo, sha, get });
	console.log(`Testing ${result.runners.length} targets, reusing ${result.ids.length} archives` +
		(result.ids.length ? ` from run ${result.run}.` : '.'));
	appendFileSync(process.env.GITHUB_OUTPUT, [
		'runners=' + JSON.stringify(result.runners),
		'ids=' + result.ids.join(','),
		'run=' + result.run,
		'check_extension=' + result.checkExtension,
		'',
	].join('\n'));
}
