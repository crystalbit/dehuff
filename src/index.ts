#!/usr/bin/env node
import { Decompiler } from './decompiler';

const args = process.argv.slice(2);

if (args.length < 1) {
  console.error('Usage: huff-decompiler <bytecode>');
  process.exit(1);
}

const bytecode = args[0];

async function main() {
  try {
    const decompiler = new Decompiler(bytecode);
    const result = await decompiler.decompile();
    console.log(result);
  } catch (error: any) {
    console.error('Error:', error.message);
    process.exit(1);
  }
}

main();
