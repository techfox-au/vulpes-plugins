# Vulpes plugins

Plugins for the Vulpes security dashboard that are published without an SSH key. Add a public plugin as a project under `src/` and in `Vulpes.Plugins.sln`, then run `./build.sh`. Microsoft 365 Audit and Secret Sharing now live in vulpes-private-plugins, so this checkout has no plugin projects until the next public one is added. `./build.sh` with no projects removes the old archives and clear-signs a `latest/manifest` that lists no packages.
