# DependoScope

This tool analyzes remote references in both Ansible and Puppet.

## Features

* DNS resolution analysis 
* Port analysis with the top twenty most popular ports and specified ports
* Placeholder detection
* Typo detection using the Tranco list and previously seen names

## Settings

1. The `dockerimage` folder contains a simple Flask application for port analysis:
   * `docker build -t dependo_scope .`
   * `docker run -p 9090:9090 dependo_scope`
2. `dependoScope` VS Code extension 
   * open the project in VS Ccode 
   * Go to `run and debug` -> `start debugging` -> type `>DependoScope` in the search bar or in `Command Palette..`
3. Install from vsce package
   * Go to `Extionsion` -> click `...` on the top right corner -> `Install from VSIX..` locate to `dependo-scope-0.0.1.vsix`
  
## For more information

* [Infrastructure as Compromise](https://securitee.org)
