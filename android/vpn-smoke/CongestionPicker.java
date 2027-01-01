package com.vetroff.vpnsmoke;

import android.app.Activity;
import android.app.Dialog;
import android.app.AlertDialog;
import android.text.InputType;
import android.widget.EditText;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

/** Local choices for the next run. No network request or VPN consent on selection. */
final class CongestionPicker extends Button {
    private final Activity host;
    private final SharedPreferences preferences;
    private final String kind, title;
    private final List<JSONObject> profiles = new ArrayList<>();
    private String selected = "auto";
    private int mbps;

    CongestionPicker(Activity activity, JSONArray catalog, String transport) {
        super(activity);
        host = activity;
        kind = transport;
        title = kind.equals("tcp") ? "TCP" : "UDP (QUIC)";
        preferences = host.getSharedPreferences("congestion", Activity.MODE_PRIVATE);
        String saved = preferences.getString(kind, "auto");
        mbps = preferences.getInt("mbps", 20);
        for (int i = 0; i < catalog.length(); i++) {
            JSONObject profile = catalog.optJSONObject(i);
            if (profile == null || !kind.equals(profile.optString("transport"))) continue;
            profiles.add(profile);
            if (profile.optBoolean("available") && saved.equals(profile.optString("id"))) selected = saved;
        }
        // Keep unavailable algorithms visible for explanation, below usable ones.
        profiles.sort((a, b) -> Boolean.compare(b.optBoolean("available"), a.optBoolean("available")));
        setAllCaps(false);
        setTextSize(16);
        setTextColor(0xff183c40);
        setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        setPadding(dp(16), dp(12), dp(16), dp(12));
        setMinHeight(dp(52));
        setBackground(round(0xffe0efed, 16));
        refresh();
        setOnClickListener(v -> showChoices());
    }

    boolean hasChoices() { return !profiles.isEmpty(); }
    String selection() { return selected.startsWith("brutal") ? selected + ":" + mbps : selected; }

    private void choose(String id, Dialog sheet) {
        selected = id;
        preferences.edit().putString(kind, id).putInt("mbps", mbps).apply();
        refresh();
        sheet.dismiss();
    }

    private void chooseRate(String id, Dialog sheet) {
        EditText input = new EditText(host);
        input.setInputType(InputType.TYPE_CLASS_NUMBER);
        input.setText(String.valueOf(mbps));
        input.selectAll();
        AlertDialog prompt = new AlertDialog.Builder(host)
                .setTitle("Скорость отправки, Мбит/с")
                .setMessage("От 1 до 10000 на одно соединение")
                .setView(input).setNegativeButton("Отмена", null)
                .setPositiveButton("Применить", null).show();
        prompt.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            int value;
            try { value = Integer.parseInt(input.getText().toString()); }
            catch (NumberFormatException e) { value = 0; }
            if (value < 1 || value > 10000) {
                input.setError("Укажите число от 1 до 10000");
                return;
            }
            mbps = value;
            prompt.dismiss();
            choose(id, sheet);
        });
    }

    private void refresh() {
        for (JSONObject p : profiles) {
            if (selected.equals(p.optString("id"))) {
                String value = p.optString("name") + (p.optBoolean("requires_mbps") ? "  " + mbps + " Мбит/с" : "");
                setText(title + "    ·    " + value + "    ▾");
                setContentDescription("Профиль " + title + ", " + value);
                return;
            }
        }
        setText(title + "    ·    Авто");
        setEnabled(false);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable round(int color, int radius) {
        GradientDrawable background = new GradientDrawable();
        background.setColor(color);
        background.setCornerRadius(dp(radius));
        return background;
    }

    private TextView text(String value, int size, int color, boolean bold) {
        TextView view = new TextView(host);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setLineSpacing(0, 1.08f);
        if (bold) view.setTypeface(Typeface.DEFAULT_BOLD);
        return view;
    }

    private void showChoices() {
        Dialog sheet = new Dialog(host, android.R.style.Theme_Material_Dialog_NoActionBar);
        Window window = sheet.getWindow();
        window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
        window.setGravity(Gravity.BOTTOM);
        sheet.setCanceledOnTouchOutside(true);
        ScrollView scroll = new ScrollView(host);
        scroll.setBackground(round(0xff191a21, 28));
        scroll.setClipToOutline(true);
        LinearLayout list = new LinearLayout(host);
        list.setOrientation(LinearLayout.VERTICAL);
        list.setPadding(dp(14), dp(14), dp(14), dp(22));
        View handle = new View(host);
        handle.setBackground(round(0xffb5b6c0, 3));
        LinearLayout.LayoutParams grip = new LinearLayout.LayoutParams(dp(32), dp(4));
        grip.gravity = Gravity.CENTER_HORIZONTAL;
        list.addView(handle, grip);
        TextView heading = text("Управление перегрузкой " + title, 21, 0xfff0eff7, true);
        heading.setPadding(dp(12), dp(18), dp(12), dp(16));
        list.addView(heading);
        for (JSONObject p : profiles) {
            boolean available = p.optBoolean("available");
            String id = p.optString("id");
            boolean active = id.equals(selected);
            LinearLayout row = new LinearLayout(host);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setPadding(dp(18), dp(14), dp(18), dp(14));
            if (active) row.setBackground(round(0xffbac9f1, 23));
            String label = p.optString("name") + (active ? "    ✓" : available ? "" : "  ·  Недоступно");
            int primary = active ? 0xff1e3055 : available ? 0xffeeeef6 : 0xffaaaab8;
            int secondary = active ? 0xff324566 : available ? 0xffc7c7d1 : 0xffa4a4b1;
            row.addView(text(label, 17, primary, true));
            row.addView(text(p.optString("description"), 15, secondary, false));
            TextView tip = text(p.optString("recommendation"), 15, secondary, false);
            tip.setPadding(0, dp(5), 0, 0);
            row.addView(tip);
            row.setSelected(active);
            row.setEnabled(available);
            if (available) {
                row.setFocusable(true);
                row.setOnClickListener(v -> {
                    if (p.optBoolean("requires_mbps")) chooseRate(id, sheet);
                    else choose(id, sheet);
                });
            }
            list.addView(row);
        }
        scroll.addView(list);
        sheet.setContentView(scroll);
        sheet.show();
        window.setLayout(ViewGroup.LayoutParams.MATCH_PARENT,
                Math.round(host.getWindow().getDecorView().getHeight() * 0.84f));
    }
}
