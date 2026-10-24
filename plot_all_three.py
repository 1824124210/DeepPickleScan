import matplotlib.pyplot as plt
import numpy as np
import seaborn as sns

# 1. 手动填入最终评测数据 (来自刚才的日志)
# 为了图表美观，我们把数据整理好
methods = ['Keyword (Baseline)', 'PickleScan (SOTA)', 'DeepPickleScan (Ours)']

# 数据录入
precision = [52.72, 100.00, 100.00]
recall    = [97.88, 90.97,  94.34]
f1_score  = [68.53, 95.27,  97.09]

# 2. 设置绘图风格
sns.set(style="whitegrid", context="paper", font_scale=1.2)
plt.rcParams['font.family'] = 'sans-serif'

x = np.arange(len(methods))
width = 0.25  # 柱子宽度

fig, ax = plt.subplots(figsize=(10, 6))

# 3. 绘制三组柱状图
rects1 = ax.bar(x - width, precision, width, label='Precision', color='#FF6F61') # 红色系：代表精确度
rects2 = ax.bar(x, recall, width, label='Recall', color='#6B5B95')        # 紫色系：代表召回
rects3 = ax.bar(x + width, f1_score, width, label='F1-Score', color='#88B04B') # 绿色系：代表综合

# 4. 设置标签和标题
ax.set_ylabel('Score (%)', fontsize=12, weight='bold')
ax.set_title('Final Comparison: Naive vs Static vs DeepPickleScan', fontsize=14, weight='bold', pad=20)
ax.set_xticks(x)
ax.set_xticklabels(methods, fontsize=11, weight='bold')
ax.set_ylim(40, 110) # 纵坐标从40开始，因为Keyword太低了，不从0开始能看清差异
ax.legend(loc='upper left', frameon=True, ncol=3)

# 5. 添加网格线
ax.yaxis.grid(True, linestyle='--', alpha=0.7)

# 6. 自动标注数值函数
def autolabel(rects):
    for rect in rects:
        height = rect.get_height()
        ax.annotate(f'{height:.1f}',
                    xy=(rect.get_x() + rect.get_width() / 2, height),
                    xytext=(0, 3),  # 3 points vertical offset
                    textcoords="offset points",
                    ha='center', va='bottom', fontsize=10, weight='bold')

autolabel(rects1)
autolabel(rects2)
autolabel(rects3)

plt.tight_layout()
plt.savefig('fig_final_3_way_comparison.png', dpi=300)
print("[+] 最终三方对比图已保存: fig_final_3_way_comparison.png")
