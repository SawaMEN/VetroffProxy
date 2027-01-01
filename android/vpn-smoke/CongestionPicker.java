package com.vetroff.vpnsmoke;

import android.app.Activity;
import android.app.Dialog;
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

    CongestionPicker(Activity activity, JSONArray catalog, String transport) {
        super(activity);
        host = activity;
        kind = transport;
        title = kind.equals("tcp") ? "TCP" : "UDP (QUIC)";
        preferences = host.getSharedPreferences("congestion", Activity.MODE_PRIVATE);
        String saved = preferences.getString(kind, "auto");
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
    String selection() { return selected; }

    private void refresh() {
        for (JSONObject p : profiles) {
            if (selected.equals(p.optString("id"))) {
                setText(title + "    ·    " + p.optString("name") + "    ▾");
                setContentDescription("Профиль " + title + ", " + p.optString("name"));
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
                    selected = id;
                    preferences.edit().putString(kind, selected).apply();
                    refresh();
                    sheet.dismiss();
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
