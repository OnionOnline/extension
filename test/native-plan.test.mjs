import assert from 'node:assert/strict';
import test from 'node:test';
import { plan, runners } from '../scripts/native-plan.mjs';

const repo = 'OnionOnline/extension';
const sha = 'a'.repeat(40);

function release() {
	const runs = {};
	for (const [file, id] of [['ci', 1], ['native-release', 2]]) {
		runs[file] = {
			id, path: '.github/workflows/' + file + '.yml', event: 'push', head_branch: 'main', head_sha: sha,
			status: 'completed', conclusion: 'success', repository: { full_name: repo }, head_repository: { full_name: repo },
		};
	}
	const artifacts = runners.map((runner, i) => ({
		id: i + 10, name: 'connector-' + runner, expired: false, digest: 'sha256:' + 'b'.repeat(64),
		workflow_run: { id: 2, head_sha: sha },
	}));
	const get = async path => {
		if (path === 'actions/runs/2/artifacts?per_page=100') return { artifacts };
		for (const [name, run] of Object.entries(runs)) {
			if (path === 'actions/workflows/' + name + '.yml/runs?event=push&branch=main&head_sha=' + sha) {
				return { workflow_runs: run ? [run] : [] };
			}
		}
		assert.fail('Unexpected request ' + path);
	};
	return { runs, artifacts, options: { event: 'release', repo, sha, get, wait: () => assert.fail('Unexpected wait') } };
}

test('pushes and pull requests run each native target once and leave extension tests to CI', async () => {
	assert.equal(new Set(runners).size, 6);
	for (const event of ['push', 'pull_request']) {
		assert.deepEqual(await plan({ event }), { runners, ids: [], run: '', checkExtension: false });
	}
});

test('a release with both successful main checks reuses every archive without retesting', async () => {
	const { options, artifacts } = release();
	assert.deepEqual(await plan(options), {
		runners: [], ids: artifacts.map(a => a.id), run: 2, checkExtension: false,
	});
});

test('absent CI and expired or deleted native archives trigger only the missing work', async () => {
	const { options, runs, artifacts } = release();
	runs.ci = null;
	artifacts[0].expired = true;
	artifacts.pop();
	assert.deepEqual(await plan(options), {
		runners: [runners[0], runners.at(-1)], ids: artifacts.slice(1).map(a => a.id), run: 2, checkExtension: true,
	});
});

test('other commits, branches, workflows, forks and cancelled runs cannot supply release archives', async () => {
	for (const change of [
		{ head_sha: 'f'.repeat(40) }, { head_branch: 'topic' }, { event: 'pull_request' },
		{ path: '.github/workflows/other.yml' }, { head_repository: { full_name: 'fork/extension' } },
		{ conclusion: 'cancelled' },
	]) {
		const { options, runs } = release();
		Object.assign(runs['native-release'], change);
		assert.deepEqual(await plan(options), { runners, ids: [], run: '', checkExtension: false });
	}
});

test('a release waits for a pending check before deciding to reuse its results', async () => {
	const { options, runs } = release();
	runs.ci.status = 'in_progress';
	options.wait = async ms => {
		assert.equal(ms, 30_000);
		runs.ci.status = 'completed';
	};
	assert.equal((await plan(options)).checkExtension, false);
	assert.equal(runs.ci.status, 'completed');
});

test('failure of either workflow or the Actions lookup blocks publication', async () => {
	for (const file of ['ci', 'native-release']) {
		const { options, runs } = release();
		runs[file].conclusion = 'failure';
		await assert.rejects(plan(options), /ended with failure/);
	}
	const { options } = release();
	options.get = async () => { throw new Error('API error'); };
	await assert.rejects(plan(options), /API error/);
});

test('invalid digests, mismatched source runs and ambiguous artifacts fail closed', async () => {
	for (const change of [{ digest: null }, { workflow_run: { id: 4, head_sha: sha } }, { workflow_run: { id: 2, head_sha: 'other' } }]) {
		const { options, artifacts } = release();
		Object.assign(artifacts[0], change);
		await assert.rejects(plan(options), /Invalid release artifact/);
	}
	const { options, artifacts } = release();
	artifacts.push({ ...artifacts[0], id: 99 });
	await assert.rejects(plan(options), /Invalid release artifact/);
});
