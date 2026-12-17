package build.bytes.temproot;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.app.Activity;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

public class TargetAppsActivity extends Activity {
    private List<ApplicationInfo> packages = new ArrayList<>();
    private boolean[] selected;
    private TargetAppsAdapter adapter;
    private EditText commandInput;
    private Button runButton;
    private TextView outputView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_target_apps);

        View toolbar = findViewById(R.id.targetAppsToolbar);
        if (toolbar != null) {
            toolbar.setOnClickListener(v -> finish());
        }

        commandInput = findViewById(R.id.targetCommandInput);
        runButton = findViewById(R.id.targetRunButton);
        outputView = findViewById(R.id.targetOutput);
        ListView list = findViewById(R.id.targetList);

        loadPackages();
        selected = new boolean[packages.size()];
        adapter = new TargetAppsAdapter();
        list.setAdapter(adapter);

        runButton.setOnClickListener(v -> runCommands());
    }

    private void loadPackages() {
        try {
            PackageManager pm = getPackageManager();
            for (ApplicationInfo info : pm.getInstalledApplications(0)) {
                if (info.packageName.equals(getPackageName())) continue;
                packages.add(info);
            }
        } catch (Exception e) {
            // no apps to list
        }
    }

    private class TargetAppsAdapter extends BaseAdapter {
        @Override
        public int getCount() {
            return packages.size();
        }

        @Override
        public Object getItem(int position) {
            return packages.get(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            if (convertView == null) {
                convertView = LayoutInflater.from(TargetAppsActivity.this)
                        .inflate(R.layout.item_target_app, parent, false);
            }
            CheckBox cb = convertView.findViewById(R.id.targetAppCheck);
            ApplicationInfo info = packages.get(position);
            CharSequence label = info.loadLabel(getPackageManager());
            cb.setText(label != null ? label : info.packageName);
            cb.setChecked(selected[position]);
            cb.setOnCheckedChangeListener(new android.widget.CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(android.widget.CompoundButton button, boolean isChecked) {
                    selected[position] = isChecked;
                }
            });
            return convertView;
        }
    }

    private void runCommands() {
        List<String> targets = new ArrayList<>();
        for (int i = 0; i < packages.size(); i++) {
            if (selected[i]) targets.add(packages.get(i).packageName);
        }
        if (targets.isEmpty()) {
            Toast.makeText(this, "Select at least one app", Toast.LENGTH_SHORT).show();
            return;
        }
        String cmd = commandInput.getText().toString().trim();
        if (cmd.isEmpty()) {
            Toast.makeText(this, "Enter a command", Toast.LENGTH_SHORT).show();
            return;
        }
        if (!suAvailable()) {
            Toast.makeText(this, "su not available - temporary root must be active", Toast.LENGTH_SHORT).show();
            return;
        }
        Thread t = new Thread(() -> {
            StringBuilder sb = new StringBuilder();
            for (String pkg : targets) {
                sb.append("=== ").append(pkg).append(" ===\n");
                try {
                    Process p = new ProcessBuilder("su", "-c", cmd)
                            .redirectErrorStream(true)
                            .start();
                    sb.append(readProcess(p));
                } catch (Exception e) {
                    sb.append("error: ").append(e).append("\n");
                }
            }
            runOnUiThread(() -> outputView.setText(sb.toString()));
        });
        t.start();
    }

    /** Checks that su exists and hands out uid=0 (temporary root active). */
    private boolean suAvailable() {
        try {
            Process p = new ProcessBuilder("su", "-c", "id").start();
            String line = null;
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                line = r.readLine();
            }
            if (p.waitFor(3, TimeUnit.SECONDS) && line != null && line.contains("uid=0")) {
                return true;
            }
            p.destroyForcibly();
        } catch (Exception e) {
            // su not on PATH (yet)
        }
        return false;
    }

    private String readProcess(Process p) throws IOException, InterruptedException {
        StringBuilder sb = new StringBuilder();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            String line;
            while ((line = r.readLine()) != null) {
                sb.append(line).append("\n");
            }
        }
        p.waitFor();
        return sb.toString();
    }
}
