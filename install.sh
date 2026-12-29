#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [ ! -f "$script_dir/ActivationAgent.java" ]; then
    echo "Missing activation source: $script_dir/ActivationAgent.java" >&2
    exit 1
fi
if ! command -v javac >/dev/null; then
    echo "No javac found; install openjdk-25-jdk" >&2
    exit 1
fi
if ! command -v curl >/dev/null || ! command -v jq >/dev/null; then
    echo "Missing curl or jq" >&2
    exit 1
fi

javac_bin="$(readlink -f "$(command -v javac)")"
java_bin="${javac_bin%/*}/java"
jar_bin="${javac_bin%/*}/jar"
if [ ! -x "$java_bin" ] || [ ! -x "$jar_bin" ]; then
    echo "Missing java or jar next to $javac_bin" >&2
    exit 1
fi

json="$(curl -fsSL 'https://portswigger.net/burp/releases/data')"
latest="$(
    jq -r '
        .ResultSet.Results[].builds[]
        | select((.BuildCategoryEdition // "") == "Burp Suite Desktop"
            and ((.BuildCategoryPlatform // "") | ascii_downcase) == "jar")
        | "\(.Version) \(.Sha256Checksum)"
    ' <<<"$json" | sort -V -k1,1 | tail -n1
)" || {
    echo "Failed to find the latest Burp Suite Desktop JAR" >&2
    exit 1
}
read -r version digest <<<"$latest"
if [ -z "$version" ] || [ -z "$digest" ]; then
    echo "Failed to find the latest Burp Suite Desktop JAR" >&2
    exit 1
fi

apps_dir="$HOME/apps"
mkdir -p "$apps_dir"
work_dir="$(mktemp -d "$apps_dir/.burper.XXXXXX")"
trap 'rm -rf "$work_dir"' EXIT
dest="$apps_dir/burp-$version"
url="https://portswigger.net/burp/releases/download?product=desktop&version=${version}&type=jar"

curl -fL --retry 3 -o "$work_dir/burp.download" "$url"
echo "$digest  $work_dir/burp.download" | sha256sum -c --quiet -

mkdir -p "$work_dir/activation-classes"
"$javac_bin" -d "$work_dir/activation-classes" "$script_dir/ActivationAgent.java"
printf 'Premain-Class: activation.ActivationAgent\n' >"$work_dir/activation.mf"
"$jar_bin" cfm "$work_dir/activation-agent.jar" "$work_dir/activation.mf" -C "$work_dir/activation-classes" .

rm -rf "$dest"
mkdir -p "$dest"
mv "$work_dir/burp.download" "$dest/burpsuite_desktop_v$version.jar"
mv "$work_dir/activation-agent.jar" "$dest/activation-agent.jar"
cat >"$dest/burp" <<EOF
#!/usr/bin/env bash
exec "$java_bin" \
    -javaagent:"$dest/activation-agent.jar" \
    -jar "$dest/burpsuite_desktop_v$version.jar" "\$@"
EOF
chmod +x "$dest/burp"

mkdir -p "$HOME/.local/bin"
ln -sfn "$dest/burp" "$HOME/.local/bin/burp"
echo "Installed Burp Suite Desktop $version with activation agent"
echo "Launcher: $HOME/.local/bin/burp"
