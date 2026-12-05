// SPDX-License-Identifier: GPL-2.0
//
// Test driver for the serpent rpcd ucode plugin. It loads the plugin file in
// PLUGIN, calls the method in METHOD with the JSON arguments in ARGS, and
// prints the result as JSON. METHOD "list" prints the method names with their
// declared arguments. A result that is not an object, such as a ubus status
// code, prints as {"status_code": N}.

'use strict';

const plugin = loadfile(getenv('PLUGIN'))().serpent;
const method = getenv('METHOD');

if (method == 'list') {
	const list = {};
	for (let name in plugin)
		list[name] = plugin[name].args ?? {};
	print(sprintf('%J\n', list));
	exit(0);
}

const args = json(getenv('ARGS') ?? '{}');
const result = plugin[method].call({ args });

print(sprintf('%J\n', type(result) == 'object' ? result : { status_code: result }));
