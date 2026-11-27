import { exec } from "child_process";

export function runShell(cmd: string) {
  exec("bash -c " + cmd);
}
