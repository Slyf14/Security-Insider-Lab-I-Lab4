#!/usr/bin/env python3
"""
Train a simple decision tree for eBPF implementation.
"""
import pandas as pd
import numpy as np
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import joblib

print("="*80)
print("TRAINING SIMPLE DECISION TREE FOR eBPF")
print("="*80)

# Load the preprocessed dataset
print("\nLoading preprocessed dataset...")
df = pd.read_csv('preprocessing_results/20_best_processed_dataset_features.csv')
print(f"Dataset shape: {df.shape}")

# Separate features and labels
X = df.drop('Label', axis=1)
y = df['Label']

print(f"\nFeatures: {len(X.columns)}")
print(f"Samples: {len(X)}")
print(f"Classes: {y.unique()}")

# Split data
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, random_state=42, stratify=y
)

print(f"\nTraining set: {len(X_train)}")
print(f"Test set: {len(X_test)}")

# Train simple decision tree with constraints for eBPF
print("\n" + "="*80)
print("TRAINING DECISION TREE")
print("="*80)
print("Constraints for eBPF:")
print("  - Max depth: 8 (reasonable for kernel code)")
print("  - Min samples split: 1000 (avoid overfitting)")
print("  - Use only top features")

# Train with constraints
tree = DecisionTreeClassifier(
    max_depth=8,
    min_samples_split=1000,
    min_samples_leaf=500,
    random_state=42
)

print("\nTraining...")
tree.fit(X_train, y_train)

# Evaluate
print("\n" + "="*80)
print("EVALUATION")
print("="*80)

y_pred = tree.predict(X_test)
accuracy = accuracy_score(y_test, y_pred)

print(f"\nAccuracy: {accuracy:.4f} ({accuracy*100:.2f}%)")
print(f"\nClassification Report:")
print(classification_report(y_test, y_pred))

print(f"\nConfusion Matrix:")
cm = confusion_matrix(y_test, y_pred)
print(cm)

# Tree statistics
print("\n" + "="*80)
print("TREE STATISTICS FOR eBPF")
print("="*80)
print(f"Total nodes: {tree.tree_.node_count}")
print(f"Max depth: {tree.tree_.max_depth}")
print(f"Leaves: {tree.tree_.n_leaves}")

# Feature importance
print("\n" + "="*80)
print("FEATURE IMPORTANCES")
print("="*80)
importances = tree.feature_importances_
for i in np.argsort(importances)[::-1]:
    if importances[i] > 0.001:  # Only show significant features
        print(f"  {X.columns[i]:40s} {importances[i]:.4f}")

# Save the model
model_path = 'classifier_results/decision_tree_for_ebpf.pkl'
joblib.dump(tree, model_path)
print(f"\n✓ Saved model to: {model_path}")

# Export tree structure for eBPF
print("\n" + "="*80)
print("EXPORTING TREE STRUCTURE FOR eBPF")
print("="*80)

def export_tree_structure(tree, feature_names):
    """Export tree in format suitable for eBPF implementation."""
    tree_ = tree.tree_
    feature_name = [
        feature_names[i] if i != -2 else "undefined!"
        for i in tree_.feature
    ]
    
    output = []
    output.append("// Decision Tree Structure")
    output.append(f"// Nodes: {tree_.node_count}")
    output.append(f"// Max Depth: {tree_.max_depth}")
    output.append(f"// Accuracy: {accuracy*100:.2f}%")
    output.append("")
    
    def recurse(node, depth):
        indent = "  " * depth
        if tree_.feature[node] != -2:  # Not a leaf
            name = feature_name[node]
            threshold = tree_.threshold[node]
            output.append(f"{indent}if (features[{list(feature_names).index(name)}] <= {threshold:.6f}) {{")
            recurse(tree_.children_left[node], depth + 1)
            output.append(f"{indent}}} else {{")
            recurse(tree_.children_right[node], depth + 1)
            output.append(f"{indent}}}")
        else:  # Leaf node
            class_idx = np.argmax(tree_.value[node])
            class_name = tree.classes_[class_idx]
            output.append(f"{indent}return {class_name};  // Leaf")
    
    recurse(0, 0)
    return "\n".join(output)

tree_code = export_tree_structure(tree, X.columns)

with open('classifier_results/tree_structure.c', 'w') as f:
    f.write(tree_code)

print(f"✓ Saved tree structure to: classifier_results/tree_structure.c")

print("\n" + "="*80)
print("DECISION TREE READY FOR eBPF!")
print("="*80)
print(f"Accuracy: {accuracy*100:.2f}%")
print(f"Nodes: {tree.tree_.node_count} (small enough for eBPF)")
print(f"Depth: {tree.tree_.max_depth} (fits in kernel)")
print("="*80)
