import matplotlib.pyplot as plt
import numpy as np

# 设置全局字体大小，使其在学术论文中更清晰
plt.rcParams.update({'font.size': 10, 'font.family': 'sans-serif'})

# ================= 1. 数据准备 =================
# 内层数据 (Malicious vs Benign)
group_names = ['Malicious\n(N=565, 52.7%)', 'Benign\n(N=508, 47.3%)']
group_size = [565, 508]

# 外层数据 (各个子类)
subgroup_names = [
    'Targeted RCE\n(Fickling)\n(452, 42.1%)', 
    'Adversarial Evasion\n(New)\n(52, 4.8%)', 
    'Legacy RCE\n(31, 2.9%)', 
    'DoS / Crash\n(30, 2.8%)',
    'Real-world\n(Hugging Face)\n(158, 14.7%)',
    'Simulated Benign\n(350, 32.6%)'
]
subgroup_size = [452, 52, 31, 30, 158, 350]

# ================= 2. 颜色配置 =================
# 内层颜色：深橙红, 深蓝
inner_colors = ['#D35400', '#2980B9']

# 外层颜色：对应内层的渐变色，重点突出 Adversarial Evasion(紫色)
outer_colors = [
    '#E67E22', # Targeted RCE
    '#8E44AD', # Adversarial Evasion (紫色高亮)
    '#E74C3C', # Legacy RCE
    '#F1948A', # DoS / Crash
    '#A9CCE3', # Real-world
    '#5DADE2'  # Simulated Benign
]

# ================= 3. 开始绘图 =================
fig, ax = plt.subplots(figsize=(10, 8), subplot_kw=dict(aspect="equal"))

# 绘制参数设置
size = 0.3  # 圆环的宽度

# 绘制外层圆环
explode_outer = [0, 0.1, 0, 0, 0, 0] # 0.1 表示把第二个元素（紫色的）分离出来

wedges_outer, texts_outer = ax.pie(
    subgroup_size, 
    radius=1, 
    colors=outer_colors,
    wedgeprops=dict(width=size, edgecolor='w', linewidth=1.5),
    startangle=270, 
    explode=explode_outer
)

# 绘制内层圆环
wedges_inner, texts_inner = ax.pie(
    group_size, 
    radius=1-size, 
    colors=inner_colors,
    wedgeprops=dict(width=size, edgecolor='w', linewidth=1.5),
    startangle=270
)

# ================= 4. 添加文本标签 =================
bbox_props = dict(boxstyle="square,pad=0.3", fc="w", ec="w", lw=0, alpha=0)
kw_inner = dict(xycoords='data', textcoords='data', arrowprops=None,
                bbox=bbox_props, zorder=0, va="center", ha="center")

for i, p in enumerate(wedges_inner):
    ang = (p.theta2 - p.theta1)/2. + p.theta1
    y = np.sin(np.deg2rad(ang))
    x = np.cos(np.deg2rad(ang))
    ax.annotate(group_names[i], xy=(x*0.5, y*0.5), color='white', fontweight='bold', **kw_inner)

kw_outer = dict(arrowprops=dict(arrowstyle="-", color="0.5"),
                bbox=bbox_props, zorder=0, va="center")

for i, p in enumerate(wedges_outer):
    ang = (p.theta2 - p.theta1)/2. + p.theta1
    y = np.sin(np.deg2rad(ang))
    x = np.cos(np.deg2rad(ang))
    
    offset = explode_outer[i]
    x_pos = (1 + offset) * np.cos(np.deg2rad(ang))
    y_pos = (1 + offset) * np.sin(np.deg2rad(ang))
    
    horizontalalignment = {-1: "right", 1: "left"}[int(np.sign(x_pos))]
    connectionstyle = f"angle,angleA=0,angleB={ang}"
    kw_outer["arrowprops"].update({"connectionstyle": connectionstyle})
    
    if i == 1:
        font_weight = 'bold'
        text_color = '#8E44AD'
    else:
        font_weight = 'normal'
        text_color = 'black'
        
    ax.annotate(subgroup_names[i], xy=(x_pos, y_pos), xytext=(1.35*np.sign(x), 1.4*y),
                horizontalalignment=horizontalalignment, fontweight=font_weight, color=text_color, **kw_outer)

# ================= 5. 保存并输出 =================
plt.tight_layout()
plt.savefig("Dataset_Distribution_Vector.pdf", format="pdf", bbox_inches='tight', transparent=True)
plt.savefig("Dataset_Distribution_HighRes.png", format="png", dpi=600, bbox_inches='tight', transparent=True)
