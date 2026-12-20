#!/usr/bin/env node
import { PreflightCommand } from "../src/cli.mjs";

const command = new PreflightCommand();
const exitCode = command.run(process.argv.slice(2));
process.exitCode = exitCode;
