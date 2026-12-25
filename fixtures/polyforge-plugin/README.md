# polyforge-plugin fixture

Synthetic manifest-only CMake plugin workspace. Two CMake projects (root and
`native/`) are detected by the plugin without executing CMake; plugin tasks are
explicit-argv tasks usable through the PolyForge worker-profile route.
